//! Artifact-level supply-chain verification, OSV malware advisory inspection,
//! release-age gating, private registry routing, and transitive lockfile auditing.
//!
//! Moves Sanctum beyond simple package-name existence checks (`HTTP HEAD 200`)
//! to version- and artifact-level safety decisions:
//!
//! - **`OpenSSF` Malicious Packages (`MAL-*`) & CVE/GHSA advisories** via OSV.dev
//!   (single-package and batch lockfile queries, pluggable via [`ArtifactInspector`]).
//! - **Release-age cooldown (`packages.min_age_hours`)** parsed from registry
//!   publication timestamps (npm `time`, `PyPI` `upload_time_iso_8601`, Cargo `pubtime`).
//! - **Pre-download install-script & yanked/deprecated detection** from registry
//!   metadata (npm `preinstall`/`install`/`postinstall`/`prepare`, `PyPI` sdist-only
//!   & `yanked`, crates.io sparse index `yanked`).
//! - **Private registry routing (`packages.private_registries`)** so internal
//!   scoped/prefixed packages query only their configured registry and never leak
//!   internal names to public registries or public advisory APIs.
//! - **Transitive lockfile verification** (`package-lock.json`, `Cargo.lock`,
//!   `requirements.txt`, `uv.lock`, `poetry.lock`) catching
//!   transitive `MAL-*` packages, lockfile tarball URL hijacking, and missing
//!   integrity digests.
//! - **Universal CEL `RuleScope::Package` evaluation** exposing structured
//!   artifact attributes to user/org policy rules.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use sanctum_types::config::{
    FailModeConfig, PackagesPolicyConfig, PolicyAction, PrivateRegistryConfig, RuleScope,
    SanctumConfig,
};
use time::OffsetDateTime;

use crate::package_policy::Registry;
#[cfg(not(test))]
use crate::package_policy::{crate_sparse_index_path, go_module_case_encode};
use crate::policy_engine::{evaluate_universal_rules, UniversalCelContext};

/// A package specifier preserving optional pinned version information.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageSpec {
    /// Target registry ecosystem.
    pub ecosystem: Registry,
    /// Normalized package name (including `@scope/` for scoped npm packages).
    pub name: String,
    /// Optional explicit version (e.g. `"4.17.21"`, `"v1.2.3"`).
    pub version: Option<String>,
    /// Whether this package was discovered as a transitive dependency in a lockfile.
    pub is_transitive: bool,
}

/// A single security advisory returned by OSV or another advisory provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryFinding {
    /// Advisory identifier (e.g. `"MAL-2026-1234"`, `"GHSA-xxxx-yyyy-zzzz"`, `"CVE-..."`).
    pub id: String,
    /// Human-readable summary.
    pub summary: String,
    /// `true` when this advisory represents an active malware / supply-chain compromise (`MAL-*`).
    pub is_malicious: bool,
}

/// Rich artifact-level metadata fetched for a specific package (and resolved version).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ArtifactMetadata {
    /// Whether the package (and requested version, if any) exists in the registry.
    pub exists: bool,
    /// Resolved concrete version string (e.g. `"2.32.3"`).
    pub resolved_version: Option<String>,
    /// UTC publication timestamp of `resolved_version`, when exposed by the registry.
    pub published_at: Option<OffsetDateTime>,
    /// Whether the resolved version is yanked or deprecated.
    pub is_yanked_or_deprecated: bool,
    /// Optional deprecation or yank explanation from the registry.
    pub deprecation_reason: Option<String>,
    /// Whether this artifact executes install-time code (npm lifecycle scripts or `PyPI` sdist-only).
    pub has_install_scripts: bool,
    /// Registry integrity digest (SRI `sha512-...` or `sha256:...`).
    pub integrity_digest: Option<String>,
    /// `OpenSSF` `MAL-*` malicious-package advisories affecting this version.
    pub malicious_advisories: Vec<AdvisoryFinding>,
    /// Non-malware vulnerability advisories (CVE/GHSA) affecting this version.
    pub vulnerability_advisories: Vec<AdvisoryFinding>,
    /// Advisory verification failure, retained alongside registry metadata so both policies apply.
    pub advisory_failure: Option<AdvisoryError>,
    /// Whether the lookup was served by a configured private registry.
    pub from_private_registry: bool,
}

impl ArtifactMetadata {
    /// Compute the publication age in whole hours relative to `now`, if known.
    #[must_use]
    pub fn age_hours(&self, now: OffsetDateTime) -> Option<u64> {
        let published = self.published_at?;
        let secs = (now - published).whole_seconds();
        if secs <= 0 {
            Some(0)
        } else {
            u64::try_from(secs / 3600).ok()
        }
    }
}

/// Result of inspecting a package artifact against its registry and advisory feeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactLookupResult {
    /// Registry responded and metadata was parsed.
    Found(ArtifactMetadata),
    /// Package or requested version does not exist on the registry.
    NotFound,
    /// Network or registry call timed out.
    TimedOut,
    /// Lookup failed with an error.
    Failed(String),
}

/// Advisory availability is distinct from a successful query that matched no advisories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryError {
    /// The advisory service exceeded the configured deadline.
    Timeout,
    /// The service could not supply a complete result.
    Unavailable(String),
}

impl AdvisoryError {
    /// Select the configured failure action.
    #[must_use]
    pub const fn action(&self, fail: &FailModeConfig) -> PolicyAction {
        match self {
            Self::Timeout => fail.on_registry_timeout,
            Self::Unavailable(_) => fail.on_registry_error,
        }
    }
}

impl std::fmt::Display for AdvisoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("OSV lookup timed out"),
            Self::Unavailable(reason) => write!(f, "OSV lookup incomplete: {reason}"),
        }
    }
}

/// Advisory results keyed by the requested ecosystem, name, and version.
pub type AdvisoryBatch =
    HashMap<(Registry, String, String), Result<Vec<AdvisoryFinding>, AdvisoryError>>;

/// Pluggable artifact inspector trait so unit/integration tests run 100% offline
/// with deterministic fixtures while production queries real registries + OSV.
pub trait ArtifactInspector: Send + Sync {
    /// Inspect a single package (and optional version) against its registry and OSV.
    fn inspect(&self, spec: &PackageSpec, policy: &PackagesPolicyConfig) -> ArtifactLookupResult;

    /// Query OSV advisories in batch for a list of `(ecosystem, name, version)` tuples.
    /// Default implementation returns no advisories (overridden by live/mock inspectors).
    fn batch_advisories(
        &self,
        specs: &[PackageSpec],
        policy: &PackagesPolicyConfig,
    ) -> AdvisoryBatch {
        let _ = (specs, policy);
        HashMap::new()
    }
}

/// A parsed dependency entry extracted from a workspace lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockfileEntry {
    /// Package identity & version.
    pub spec: PackageSpec,
    /// Source / resolved download URL from the lockfile (if present).
    pub resolved_url: Option<String>,
    /// Integrity / checksum digest from the lockfile (if present).
    pub integrity: Option<String>,
    /// Optional additional distribution URLs recorded for wheels and source archives.
    pub distribution_urls: Vec<String>,
    /// Whether the lockfile itself marks install scripts (e.g. `package-lock.json` `hasInstallScript`).
    pub has_install_script: bool,
    /// Source lockfile filename for diagnostics.
    pub lockfile: String,
}

/// A single supply-chain finding produced by evaluating a package or lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplyChainFinding {
    /// Enforcement action determined by policy.
    pub action: PolicyAction,
    /// Rule / check identifier (e.g. `"malicious-package"`, `"release-age"`, `"lockfile-hijack"`).
    pub rule_id: String,
    /// Package name.
    pub package: String,
    /// Package version, if known.
    pub version: Option<String>,
    /// Human-readable explanation.
    pub message: String,
}

/// Aggregated result of evaluating one or more packages/lockfiles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SupplyChainVerdict {
    /// Blocking reasons (hard deny).
    pub blocks: Vec<SupplyChainFinding>,
    /// Approval prompts (`ask`).
    pub asks: Vec<SupplyChainFinding>,
    /// Non-blocking warnings.
    pub warnings: Vec<SupplyChainFinding>,
}

impl SupplyChainVerdict {
    /// Record a finding under the bucket corresponding to its `action`.
    pub fn push(&mut self, finding: SupplyChainFinding) {
        match finding.action {
            PolicyAction::Block | PolicyAction::Quarantine | PolicyAction::Redact => {
                self.blocks.push(finding);
            }
            PolicyAction::Ask => self.asks.push(finding),
            PolicyAction::Warn => self.warnings.push(finding),
            PolicyAction::Log | PolicyAction::Allow => {}
        }
    }

    /// Returns `true` if any finding blocks installation.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        !self.blocks.is_empty()
    }

    /// Merge another verdict into `self`.
    pub fn merge(&mut self, other: Self) {
        self.blocks.extend(other.blocks);
        self.asks.extend(other.asks);
        self.warnings.extend(other.warnings);
    }
}

/// Return the canonical ecosystem key used in `PrivateRegistryConfig` and CEL rules.
#[must_use]
pub const fn registry_ecosystem_key(registry: &Registry) -> &'static str {
    match registry {
        Registry::Npm => "npm",
        Registry::PyPI => "pypi",
        Registry::Go => "go",
        Registry::CratesIo => "cargo",
        Registry::Homebrew => "brew",
        Registry::NuGet => "nuget",
        Registry::MavenCentral => "maven",
        Registry::GradlePlugin => "gradle",
    }
}

/// Return the OSV.dev ecosystem identifier for a [`Registry`].
#[must_use]
pub const fn osv_ecosystem_name(registry: &Registry) -> Option<&'static str> {
    match registry {
        Registry::Npm => Some("npm"),
        Registry::PyPI => Some("PyPI"),
        Registry::Go => Some("Go"),
        Registry::CratesIo => Some("crates.io"),
        Registry::NuGet => Some("NuGet"),
        Registry::MavenCentral | Registry::GradlePlugin => Some("Maven"),
        Registry::Homebrew => None,
    }
}

/// Resolve a matching [`PrivateRegistryConfig`] for `(name, registry)`.
///
/// Prefers rules with an explicit `scope` prefix (e.g. `"@acme/*"` or `"acme-"`)
/// before falling back to an ecosystem-wide private registry (`scope: None`).
#[must_use]
pub fn resolve_private_registry<'a>(
    name: &str,
    registry: &Registry,
    private_registries: &'a [PrivateRegistryConfig],
) -> Option<&'a PrivateRegistryConfig> {
    let normalize = |s: &str| match registry {
        Registry::PyPI => {
            let mut normalized = String::new();
            for c in s.chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !normalized.ends_with('-') {
                        normalized.push('-');
                    }
                } else {
                    normalized.push(c.to_ascii_lowercase());
                }
            }
            normalized
        }
        Registry::CratesIo => s.to_ascii_lowercase().replace('_', "-"),
        Registry::Npm | Registry::NuGet => s.to_ascii_lowercase(),
        _ => s.to_owned(),
    };
    let name = normalize(name);
    let eco = registry_ecosystem_key(registry);
    let mut best = None;
    let mut specificity = 0;
    for cfg in private_registries
        .iter()
        .filter(|cfg| cfg.ecosystem.eq_ignore_ascii_case(eco))
    {
        let prefix = normalize(
            cfg.scope
                .as_deref()
                .unwrap_or("")
                .trim()
                .trim_end_matches('*'),
        );
        if name.starts_with(&prefix) && (best.is_none() || prefix.len() > specificity) {
            specificity = prefix.len();
            best = Some(cfg);
        }
    }
    best
}

/// Parse an npm install argument (e.g. `"lodash@4.17.21"`, `"@scope/pkg@^1.2.0"`, `"express"`)
/// into `(name, Option<exact_version>)`.
#[must_use]
pub fn parse_npm_spec(raw: &str) -> Option<PackageSpec> {
    let token = raw.trim();
    if token.is_empty()
        || token.starts_with('-')
        || token.starts_with('.')
        || token.starts_with('/')
        || token.contains("://")
        || token.starts_with("git+")
    {
        return None;
    }

    let (name, version_raw) = if let Some(rest) = token.strip_prefix('@') {
        let slash = rest.find('/')?;
        let after_slash = &rest[slash + 1..];
        after_slash.find('@').map_or((token, None), |at_pos| {
            let full_name = &token[..1 + slash + 1 + at_pos];
            let ver = &after_slash[at_pos + 1..];
            (full_name, Some(ver))
        })
    } else if let Some((n, v)) = token.split_once('@') {
        (n, Some(v))
    } else {
        (token, None)
    };

    if !crate::package_policy::is_valid_curl_package_name(name) {
        return None;
    }

    let version = version_raw.and_then(|v| {
        let cleaned = v.trim().trim_start_matches('=').trim_start_matches('v');
        (!cleaned.is_empty()
            && !cleaned.contains('*')
            && cleaned != "latest"
            && cleaned != "next"
            && cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .then(|| cleaned.to_owned())
    });

    Some(PackageSpec {
        ecosystem: Registry::Npm,
        name: name.to_owned(),
        version,
        is_transitive: false,
    })
}

/// Parse a pip install argument (e.g. `"requests==2.32.3"`, `"uvicorn[standard]>=0.30.0"`)
/// into a [`PackageSpec`].
#[must_use]
pub fn parse_pip_spec(raw: &str) -> Option<PackageSpec> {
    let token = raw.trim();
    if token.is_empty()
        || token.starts_with('-')
        || token.starts_with('.')
        || token.starts_with('/')
        || token.contains("://")
        || token.starts_with("git+")
    {
        return None;
    }

    let (base, version) = if let Some((n, v)) = token.split_once("==") {
        let ver = v.split([';', ' ', ',']).next().unwrap_or("").trim();
        (n, (!ver.is_empty()).then(|| ver.to_owned()))
    } else {
        let end = token
            .find(['>', '<', '!', '~', ';', ' '])
            .unwrap_or(token.len());
        (&token[..end], None)
    };

    // Strip extras like `uvicorn[standard]`
    let name = base.split('[').next().unwrap_or(base).trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }

    Some(PackageSpec {
        ecosystem: Registry::PyPI,
        name: name.to_owned(),
        version,
        is_transitive: false,
    })
}

/// Parse an npm packument JSON body into [`ArtifactMetadata`].
#[must_use]
pub fn parse_npm_packument_metadata(
    body: &str,
    requested_version: Option<&str>,
) -> Option<ArtifactMetadata> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let versions = json
        .get("versions")
        .and_then(serde_json::Value::as_object)?;

    let resolved_version = requested_version
        .filter(|v| versions.contains_key(*v))
        .map(str::to_owned)
        .or_else(|| {
            json.get("dist-tags")
                .and_then(|t| t.get("latest"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .or_else(|| versions.keys().next_back().cloned())?;

    // If caller asked for a specific version that doesn't exist, treat as NotFound.
    if let Some(req) = requested_version {
        if !versions.contains_key(req) {
            return None;
        }
    }

    let ver_obj = versions.get(&resolved_version)?;

    let published_at = json
        .get("time")
        .and_then(|t| t.get(&resolved_version))
        .and_then(serde_json::Value::as_str)
        .and_then(|ts| {
            OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339).ok()
        });

    let deprecation_reason = ver_obj
        .get("deprecated")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let is_yanked_or_deprecated = deprecation_reason.is_some();

    let has_install_scripts = ver_obj
        .get("scripts")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|scripts| {
            ["preinstall", "install", "postinstall", "prepare"]
                .iter()
                .any(|k| {
                    scripts
                        .get(*k)
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|v| !v.trim().is_empty())
                })
        });

    let integrity_digest = ver_obj
        .get("dist")
        .and_then(|d| d.get("integrity"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    Some(ArtifactMetadata {
        exists: true,
        resolved_version: Some(resolved_version),
        published_at,
        is_yanked_or_deprecated,
        deprecation_reason,
        has_install_scripts,
        integrity_digest,
        malicious_advisories: Vec::new(),
        vulnerability_advisories: Vec::new(),
        advisory_failure: None,
        from_private_registry: false,
    })
}

/// Parse a `PyPI` JSON API response (`/pypi/<name>/json` or `/pypi/<name>/<ver>/json`).
#[must_use]
pub fn parse_pypi_json_metadata(body: &str) -> Option<ArtifactMetadata> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let info = json.get("info")?;
    let resolved_version = info
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)?;

    let urls = json
        .get("urls")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut earliest_published: Option<OffsetDateTime> = None;
    let mut has_wheel = false;
    let mut has_sdist = false;
    let mut all_yanked = !urls.is_empty();
    let mut yanked_reason: Option<String> = None;
    let mut sha256_digest: Option<String> = None;

    for entry in &urls {
        if let Some(ts) = entry
            .get("upload_time_iso_8601")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| {
                OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
            })
        {
            earliest_published = Some(earliest_published.map_or(ts, |cur| cur.min(ts)));
        }
        match entry.get("packagetype").and_then(serde_json::Value::as_str) {
            Some("bdist_wheel") => has_wheel = true,
            Some("sdist") => has_sdist = true,
            _ => {}
        }
        let yanked = entry
            .get("yanked")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !yanked {
            all_yanked = false;
        } else if yanked_reason.is_none() {
            yanked_reason = entry
                .get("yanked_reason")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);
        }
        if sha256_digest.is_none() {
            sha256_digest = entry
                .get("digests")
                .and_then(|d| d.get("sha256"))
                .and_then(serde_json::Value::as_str)
                .map(|h| format!("sha256:{h}"));
        }
    }

    let info_yanked = info
        .get("yanked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if info_yanked && yanked_reason.is_none() {
        yanked_reason = info
            .get("yanked_reason")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
    }

    Some(ArtifactMetadata {
        exists: true,
        resolved_version: Some(resolved_version),
        published_at: earliest_published,
        is_yanked_or_deprecated: info_yanked || all_yanked,
        deprecation_reason: yanked_reason,
        // PyPI sdist-only packages execute `setup.py` at install time.
        has_install_scripts: has_sdist && !has_wheel,
        integrity_digest: sha256_digest,
        malicious_advisories: Vec::new(),
        vulnerability_advisories: Vec::new(),
        advisory_failure: None,
        from_private_registry: false,
    })
}

/// Parse a crates.io sparse index NDJSON body into [`ArtifactMetadata`].
#[must_use]
pub fn parse_crates_sparse_index_metadata(
    body: &str,
    requested_version: Option<&str>,
) -> Option<ArtifactMetadata> {
    let mut chosen: Option<serde_json::Value> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if let Some(req) = requested_version {
            if val.get("vers").and_then(serde_json::Value::as_str) == Some(req) {
                chosen = Some(val);
                break;
            }
        } else {
            chosen = Some(val);
        }
    }

    let entry = chosen?;
    let resolved_version = entry
        .get("vers")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)?;
    let yanked = entry
        .get("yanked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let cksum = entry
        .get("cksum")
        .and_then(serde_json::Value::as_str)
        .map(|h| format!("sha256:{h}"));

    Some(ArtifactMetadata {
        exists: true,
        resolved_version: Some(resolved_version),
        published_at: entry["pubtime"].as_str().and_then(|ts| {
            OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339).ok()
        }),
        is_yanked_or_deprecated: yanked,
        deprecation_reason: yanked.then(|| "crate version is yanked on crates.io".to_owned()),
        has_install_scripts: false,
        integrity_digest: cksum,
        malicious_advisories: Vec::new(),
        vulnerability_advisories: Vec::new(),
        advisory_failure: None,
        from_private_registry: false,
    })
}

/// Parse a Go proxy `.info` / `@latest` JSON response into [`ArtifactMetadata`].
#[must_use]
pub fn parse_go_info_metadata(body: &str) -> Option<ArtifactMetadata> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let version = json
        .get("Version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)?;
    Some(ArtifactMetadata {
        exists: true,
        resolved_version: Some(version),
        // GOPROXY's Time is a VCS commit timestamp, not a registry publication date.
        published_at: None,
        is_yanked_or_deprecated: false,
        deprecation_reason: None,
        has_install_scripts: false,
        integrity_digest: None,
        malicious_advisories: Vec::new(),
        vulnerability_advisories: Vec::new(),
        advisory_failure: None,
        from_private_registry: false,
    })
}

/// Parse an OSV `/v1/query` JSON response into [`AdvisoryFinding`]s, separating
/// `OpenSSF` Malicious Packages (`MAL-*`) from standard CVEs/GHSAs.
///
/// # Errors
/// Returns an availability error on malformed or incomplete results.
pub fn parse_osv_advisories(
    json: &serde_json::Value,
) -> Result<Vec<AdvisoryFinding>, AdvisoryError> {
    let invalid = || AdvisoryError::Unavailable("invalid advisory response".to_owned());
    let obj = json.as_object().ok_or_else(invalid)?;
    // An empty object is OSV's documented response when the package is unaffected.
    if obj.contains_key("error")
        || obj
            .get("next_page_token")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty())
    {
        return Err(AdvisoryError::Unavailable(
            "error or incomplete page of advisories".to_owned(),
        ));
    }
    let Some(vulns) = obj.get("vulns") else {
        return if obj.is_empty() {
            Ok(Vec::new())
        } else {
            Err(invalid())
        };
    };
    vulns
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|v| {
            let id = v
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(invalid)?;
            let summary = v
                .get("summary")
                .or_else(|| v.get("details"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("security advisory")
                .lines()
                .next()
                .unwrap_or("security advisory")
                .chars()
                .take(180)
                .collect();
            Ok(AdvisoryFinding {
                id: id.to_owned(),
                summary,
                is_malicious: id.starts_with("MAL-"),
            })
        })
        .collect()
}

/// Decode one OSV batch in request order. Partial or malformed responses are availability failures.
///
/// # Errors
/// Returns an availability error when OSV omits any requested result.
pub fn parse_osv_batch(
    body: &[u8],
    count: usize,
) -> Result<Vec<Result<Vec<AdvisoryFinding>, AdvisoryError>>, AdvisoryError> {
    let json: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| AdvisoryError::Unavailable(e.to_string()))?;
    let results = json
        .get("results")
        .and_then(serde_json::Value::as_array)
        .filter(|a| a.len() == count)
        .ok_or_else(|| {
            AdvisoryError::Unavailable("incorrect number of batch results".to_owned())
        })?;
    Ok(results.iter().map(parse_osv_advisories).collect())
}

/// Evaluate an inspected [`ArtifactMetadata`] against [`PackagesPolicyConfig`],
/// optional full [`SanctumConfig`] (`RuleScope::Package` CEL rules), and `now`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn evaluate_artifact_safety(
    spec: &PackageSpec,
    meta: &ArtifactMetadata,
    policy: &PackagesPolicyConfig,
    full_config: Option<&SanctumConfig>,
    now: OffsetDateTime,
) -> SupplyChainVerdict {
    let mut verdict = SupplyChainVerdict::default();
    let ver_label = meta
        .resolved_version
        .as_deref()
        .or(spec.version.as_deref())
        .unwrap_or("latest");

    if let Some(error) = &meta.advisory_failure {
        verdict.push(SupplyChainFinding {
            action: full_config.map_or_else(
                || error.action(&FailModeConfig::default()),
                |cfg| error.action(&cfg.fail_mode),
            ),
            rule_id: "advisory-unavailable".to_owned(),
            package: spec.name.clone(),
            version: meta
                .resolved_version
                .clone()
                .or_else(|| spec.version.clone()),
            message: format!("{} {}@{ver_label}: {error}", spec.ecosystem, spec.name),
        });
    }
    // 1. OpenSSF Malicious Package (`MAL-*`) advisories -> highest-priority supply-chain block!
    if !meta.malicious_advisories.is_empty() {
        let ids: Vec<&str> = meta
            .malicious_advisories
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        let first_summary = meta
            .malicious_advisories
            .first()
            .map_or("malicious package", |a| a.summary.as_str());
        verdict.push(SupplyChainFinding {
            action: policy.action_on_malicious,
            rule_id: "malicious-package".to_owned(),
            package: spec.name.clone(),
            version: meta
                .resolved_version
                .clone()
                .or_else(|| spec.version.clone()),
            message: format!(
                "Malicious package advisory ({}) for {} {}@{}: {}",
                ids.join(", "),
                spec.ecosystem,
                spec.name,
                ver_label,
                first_summary
            ),
        });
    }

    // 2. Vulnerability advisories (CVE / GHSA).
    if !meta.vulnerability_advisories.is_empty() {
        let ids: Vec<&str> = meta
            .vulnerability_advisories
            .iter()
            .take(5)
            .map(|a| a.id.as_str())
            .collect();
        verdict.push(SupplyChainFinding {
            action: policy.action_on_vulnerability,
            rule_id: "vulnerable-package".to_owned(),
            package: spec.name.clone(),
            version: meta
                .resolved_version
                .clone()
                .or_else(|| spec.version.clone()),
            message: format!(
                "Known vulnerability advisories ({}) affect {} {}@{}",
                ids.join(", "),
                spec.ecosystem,
                spec.name,
                ver_label
            ),
        });
    }

    // 3. Release-age cooldown (`packages.min_age_hours`).
    let age_hours = meta.age_hours(now);
    if policy.min_age_hours > 0 {
        if let Some(age) = age_hours {
            if age < policy.min_age_hours {
                verdict.push(SupplyChainFinding {
                    action: policy.action_on_new_package,
                    rule_id: "release-age-cooldown".to_owned(),
                    package: spec.name.clone(),
                    version: meta
                        .resolved_version
                        .clone()
                        .or_else(|| spec.version.clone()),
                    message: format!(
                        "{} {}@{} was published {}h ago (minimum release age policy is {}h)",
                        spec.ecosystem, spec.name, ver_label, age, policy.min_age_hours
                    ),
                });
            }
        }
    }

    // 4. Yanked or deprecated versions.
    if meta.is_yanked_or_deprecated {
        let detail = meta
            .deprecation_reason
            .as_deref()
            .unwrap_or("marked yanked/deprecated by registry");
        verdict.push(SupplyChainFinding {
            action: PolicyAction::Warn,
            rule_id: "yanked-or-deprecated".to_owned(),
            package: spec.name.clone(),
            version: meta
                .resolved_version
                .clone()
                .or_else(|| spec.version.clone()),
            message: format!(
                "{} {}@{} is yanked/deprecated: {detail}",
                spec.ecosystem, spec.name, ver_label
            ),
        });
    }

    // 5. Install-time lifecycle scripts discovered in registry metadata before download.
    if meta.has_install_scripts {
        verdict.push(SupplyChainFinding {
            action: policy.action_on_install_scripts,
            rule_id: "install-scripts-metadata".to_owned(),
            package: spec.name.clone(),
            version: meta.resolved_version.clone().or_else(|| spec.version.clone()),
            message: format!(
                "{} {}@{} executes install-time scripts (use --ignore-scripts / --only-binary :all:)",
                spec.ecosystem, spec.name, ver_label
            ),
        });
    }

    // 6. Universal CEL `RuleScope::Package` rules!
    if let Some(cfg) = full_config {
        if cfg
            .rules
            .iter()
            .any(|r| r.scope == RuleScope::Package || r.scope == RuleScope::All)
        {
            let ctx = UniversalCelContext {
                scope: RuleScope::Package,
                tool_name: "package".to_owned(),
                package_name: spec.name.clone(),
                package_version: meta
                    .resolved_version
                    .clone()
                    .or_else(|| spec.version.clone())
                    .unwrap_or_default(),
                package_ecosystem: registry_ecosystem_key(&spec.ecosystem).to_owned(),
                package_age_hours: age_hours.map_or(-1, |h| i64::try_from(h).unwrap_or(i64::MAX)),
                has_install_scripts: meta.has_install_scripts,
                is_yanked: meta.is_yanked_or_deprecated,
                has_malicious_advisory: !meta.malicious_advisories.is_empty(),
                is_transitive: spec.is_transitive,
                ..Default::default()
            };
            let cel_res = evaluate_universal_rules(cfg, &ctx);
            if let Some(action) = cel_res.action {
                verdict.push(SupplyChainFinding {
                    action,
                    rule_id: cel_res.rule_id.unwrap_or_else(|| "cel-package".to_owned()),
                    package: spec.name.clone(),
                    version: meta
                        .resolved_version
                        .clone()
                        .or_else(|| spec.version.clone()),
                    message: cel_res.message.unwrap_or_else(|| {
                        format!(
                            "Package policy rule matched {} {}@{}",
                            spec.ecosystem, spec.name, ver_label
                        )
                    }),
                });
            }
        }
    }

    verdict
}

// ============================================================================
// Transitive Lockfile Parsers & Workspace Auditing
// ============================================================================

fn npm_tarball_matches(path: &str, spec: &PackageSpec) -> bool {
    let Some(version) = &spec.version else {
        return false;
    };
    let name = &spec.name;
    let basename = name.rsplit('/').next().unwrap_or(name);
    path.replace("%2F", "/").replace("%2f", "/") == format!("/{name}/-/{basename}-{version}.tgz")
}

/// Default trusted public registry hosts per ecosystem for lockfile URL verification.
fn is_trusted_registry_url(
    raw: &str,
    spec: &PackageSpec,
    policy: &PackagesPolicyConfig,
    local_port: Option<u16>,
) -> bool {
    if spec.ecosystem == Registry::Npm {
        if let (Some(port), Some(ver)) = (local_port, spec.version.as_deref()) {
            let encoded = spec.name.replace('/', "%2F");
            let unscoped = spec.name.rsplit('/').next().unwrap_or(&spec.name);
            if raw
                == format!("http://127.0.0.1:{port}/registry/npm/{encoded}/-/{unscoped}-{ver}.tgz")
            {
                return true;
            }
        }
    }
    let raw = if spec.ecosystem == Registry::CratesIo {
        raw.strip_prefix("registry+")
            .or_else(|| raw.strip_prefix("sparse+"))
            .unwrap_or(raw)
    } else {
        raw
    };
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if let Some(reg) =
        resolve_private_registry(&spec.name, &spec.ecosystem, &policy.private_registries)
    {
        let Ok(base) = reqwest::Url::parse(&reg.url) else {
            return false;
        };
        let path = base.path().trim_end_matches('/');
        if url.origin() != base.origin() {
            return false;
        }
        let Some(suffix) = url.path().strip_prefix(path) else {
            return false;
        };
        return if spec.ecosystem == Registry::Npm {
            npm_tarball_matches(suffix, spec)
        } else {
            suffix.is_empty() || suffix.starts_with('/')
        };
    }
    if url.scheme() != "https" || url.port().is_some() {
        return false;
    }
    match spec.ecosystem {
        Registry::Npm => {
            matches!(
                url.host_str(),
                Some("registry.npmjs.org" | "registry.yarnpkg.com")
            ) && npm_tarball_matches(url.path(), spec)
        }
        Registry::PyPI => matches!(url.host_str(), Some("files.pythonhosted.org" | "pypi.org")),
        Registry::CratesIo => {
            url.host_str() == Some("index.crates.io")
                || (url.host_str() == Some("github.com")
                    && url.path().trim_end_matches('/') == "/rust-lang/crates.io-index")
        }
        _ => false,
    }
}

/// Extract all direct and transitive package entries from a `package-lock.json` file (v2/v3 or v1).
fn parse_package_lock_json(content: &str) -> Result<Vec<LockfileEntry>, String> {
    let json: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| format!("invalid JSON at line {}, column {}", e.line(), e.column()))?;
    let mut entries = Vec::new();

    if let Some(packages) = json.get("packages").and_then(serde_json::Value::as_object) {
        for (pkg_path, obj) in packages {
            if pkg_path.is_empty() {
                continue; // root project
            }
            let Some(version) = obj.get("version").and_then(serde_json::Value::as_str) else {
                continue;
            };
            // Derive package name from `node_modules/<name>` or `node_modules/a/node_modules/<name>`.
            let Some((_, installed_name)) = pkg_path.rsplit_once("node_modules/") else {
                continue; // local workspace member, never disclose it to a public advisory service
            };
            let name = obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(installed_name)
                .trim();
            if name.is_empty() {
                continue;
            }
            let direct = packages.get("").is_some_and(|root| {
                [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ]
                .iter()
                .any(|key| {
                    root.get(key)
                        .is_some_and(|deps| deps.get(installed_name).is_some())
                })
            });
            let is_transitive = !direct || pkg_path.matches("node_modules/").count() > 1;
            let resolved_url = obj
                .get("resolved")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let integrity = obj
                .get("integrity")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let has_install_script = obj
                .get("hasInstallScript")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);

            entries.push(LockfileEntry {
                spec: PackageSpec {
                    ecosystem: Registry::Npm,
                    name: name.to_owned(),
                    version: Some(version.to_owned()),
                    is_transitive,
                },
                resolved_url,
                integrity,
                has_install_script,
                distribution_urls: Vec::new(),
                lockfile: "package-lock.json".to_owned(),
            });
        }
        return Ok(entries);
    }

    // Lockfile v1 fallback: recursively walk `dependencies`.
    if let Some(deps) = json
        .get("dependencies")
        .and_then(serde_json::Value::as_object)
    {
        collect_npm_v1_deps(deps, false, &mut entries);
    } else if json
        .get("lockfileVersion")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err("expected a packages or dependencies object".to_owned());
    }

    Ok(entries)
}

fn collect_npm_v1_deps(
    deps: &serde_json::Map<String, serde_json::Value>,
    is_transitive: bool,
    out: &mut Vec<LockfileEntry>,
) {
    for (name, obj) in deps {
        if let Some(version) = obj.get("version").and_then(serde_json::Value::as_str) {
            out.push(LockfileEntry {
                spec: PackageSpec {
                    ecosystem: Registry::Npm,
                    name: name.clone(),
                    version: Some(version.to_owned()),
                    is_transitive,
                },
                resolved_url: obj
                    .get("resolved")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                integrity: obj
                    .get("integrity")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                has_install_script: false,
                distribution_urls: Vec::new(),
                lockfile: "package-lock.json".to_owned(),
            });
        }
        if let Some(nested) = obj
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
        {
            collect_npm_v1_deps(nested, true, out);
        }
    }
}

/// Extract all direct and transitive crates from a `Cargo.lock` file.
fn parse_cargo_lock(packages: &[toml::Value]) -> Vec<LockfileEntry> {
    packages
        .iter()
        .filter_map(|pkg| {
            let name = pkg.get("name").and_then(toml::Value::as_str)?;
            let version = pkg.get("version").and_then(toml::Value::as_str)?;
            let source = pkg
                .get("source")
                .and_then(toml::Value::as_str)
                .map(str::to_owned);
            // Skip workspace local path crates (which have no `source`).
            let registry_source = source.as_ref()?;
            if !registry_source.starts_with("registry+") && !registry_source.starts_with("sparse+")
            {
                return None;
            }
            let checksum = pkg
                .get("checksum")
                .and_then(toml::Value::as_str)
                .map(|c| format!("sha256:{c}"));
            Some(LockfileEntry {
                spec: PackageSpec {
                    ecosystem: Registry::CratesIo,
                    name: name.to_owned(),
                    version: Some(version.to_owned()),
                    is_transitive: true,
                },
                resolved_url: source,
                integrity: checksum,
                has_install_script: false,
                distribution_urls: Vec::new(),
                lockfile: "Cargo.lock".to_owned(),
            })
        })
        .collect()
}

/// Inspect pinned requirements and their optional pip-tools hash continuations.
fn parse_requirements_lock(content: &str) -> Result<Vec<LockfileEntry>, String> {
    let mut entries = Vec::new();
    let joined = content.replace("\\\r\n", " ").replace("\\\n", " ");
    for (i, raw_line) in joined.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line == "--require-hashes" {
            continue;
        }
        let requirement = line.split(';').next().unwrap_or(line).trim();
        let pin = requirement.split_whitespace().next().unwrap_or("");
        let spec = parse_pip_spec(pin)
            .filter(|s| {
                s.version.as_deref().is_some_and(|v| {
                    !v.contains('*')
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".+-_!".contains(&b))
                })
            })
            .ok_or_else(|| {
                format!(
                    "requirements.txt entry {} needs a pinned registry version for auditing",
                    i + 1
                )
            })?;
        let integrity = line
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("--hash=").map(str::to_owned));
        entries.push(LockfileEntry {
            spec,
            resolved_url: None,
            integrity,
            has_install_script: false,
            distribution_urls: Vec::new(),
            lockfile: "requirements.txt".to_owned(),
        });
    }
    Ok(entries)
}

/// Extract registry packages from Python lockfile package tables.
fn parse_python_toml_lock(packages: &[toml::Value], filename: &str) -> Vec<LockfileEntry> {
    packages
        .iter()
        .filter_map(|pkg| {
            let name = pkg.get("name").and_then(toml::Value::as_str)?;
            let version = pkg.get("version").and_then(toml::Value::as_str)?;
            let source = pkg.get("source");
            // A directory, editable, workspace, git, or direct-URL dependency is not a registry identity.
            let registry_url = if let Some(source) = source {
                if filename == "uv.lock" {
                    Some(source.get("registry")?.as_str()?)
                } else if source.get("type").and_then(toml::Value::as_str) == Some("legacy") {
                    Some(source.get("url")?.as_str()?)
                } else {
                    return None;
                }
            } else {
                None
            };
            let files = pkg
                .get("sdist")
                .into_iter()
                .chain(
                    ["wheels", "files"]
                        .into_iter()
                        .filter_map(|k| pkg.get(k)?.as_array())
                        .flatten(),
                )
                .collect::<Vec<_>>();
            let distribution_urls = files
                .iter()
                .filter_map(|f| f.get("url")?.as_str().map(str::to_owned))
                .collect();
            // A usable aggregate means every recorded distribution has a strong digest.
            let integrity = files
                .first()
                .and_then(|f| f.get("hash")?.as_str())
                .filter(|_| {
                    files.iter().all(|f| {
                        f.get("hash")
                            .and_then(toml::Value::as_str)
                            .is_some_and(valid_python_hash)
                    })
                })
                .map(str::to_owned);
            Some(LockfileEntry {
                spec: PackageSpec {
                    ecosystem: Registry::PyPI,
                    name: name.to_owned(),
                    version: Some(version.to_owned()),
                    is_transitive: true,
                },
                resolved_url: registry_url.map(str::to_owned),
                integrity,
                has_install_script: false,
                distribution_urls,
                lockfile: filename.to_owned(),
            })
        })
        .collect()
}

fn read_lockfile(file: std::fs::File, filename: &str) -> Result<String, String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    let mut content = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut content)
        .map_err(|e| format!("{filename}: {e}"))?;
    if content.len() as u64 > MAX_BYTES {
        return Err(format!("{filename} exceeds the 16 MiB audit limit"));
    }
    Ok(content)
}

/// Read the exact requirements file named by pip, including non-default filenames.
pub(crate) fn read_requirements_file(dir: &Path, name: &str) -> Result<Vec<LockfileEntry>, String> {
    // Public advisory lookups must never receive names read from outside this workspace.
    let root = dir
        .canonicalize()
        .map_err(|_| "package workspace directory is unavailable")?;
    let path = root.join(name);
    let parent = path.parent().and_then(|p| p.canonicalize().ok());
    if !parent.is_some_and(|p| p.starts_with(&root)) {
        return Err("requirements file is outside the package workspace".to_owned());
    }
    let file = sanctum_types::fs_safety::open_regular_file(&path)
        .map_err(|e| format!("requirements file: {e}"))?;
    parse_requirements_lock(&read_lockfile(file, "requirements file")?)
}

fn valid_python_hash(hash: &str) -> bool {
    hash.split_once(':').is_some_and(|(algo, digest)| {
        matches!(
            (algo, digest.len()),
            ("sha256", 64) | ("sha384", 96) | ("sha512", 128)
        ) && digest.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// Registry lockfiles supported by the workspace scanner.
pub const SUPPORTED_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "Cargo.lock",
    "requirements.txt",
    "uv.lock",
    "poetry.lock",
];

/// Discover and parse supported lockfiles directly in the given directory.
///
/// # Errors
///
/// Returns the lockfile name and cause if a present file cannot be audited.
pub fn discover_workspace_lockfile_entries(
    workspace_dir: &Path,
    filenames: &[&str],
) -> Result<Vec<LockfileEntry>, String> {
    let mut all = Vec::new();
    if !workspace_dir.is_dir() {
        return Err("package workspace directory is unavailable".to_owned());
    }
    for &filename in filenames {
        if !SUPPORTED_LOCKFILES.contains(&filename) {
            return Err("unsupported lockfile name".to_owned());
        }
        let file = match sanctum_types::fs_safety::open_regular_file(&workspace_dir.join(filename))
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{filename}: {e}")),
        };
        let content = read_lockfile(file, filename)?;
        let entries = match filename {
            "package-lock.json" => {
                parse_package_lock_json(&content).map_err(|e| format!("{filename}: {e}"))?
            }
            "requirements.txt" => parse_requirements_lock(&content)?,
            _ => {
                let val: toml::Value =
                    toml::from_str(&content).map_err(|_| format!("{filename}: invalid TOML"))?;
                let packages = val
                    .get("package")
                    .and_then(toml::Value::as_array)
                    .ok_or_else(|| format!("{filename}: missing package array"))?;
                if packages.iter().any(|p| {
                    p.get("name").and_then(toml::Value::as_str).is_none()
                        || p.get("version").and_then(toml::Value::as_str).is_none()
                }) {
                    return Err(format!(
                        "{filename}: package entry missing a name or version"
                    ));
                }
                if filename == "Cargo.lock" {
                    parse_cargo_lock(packages)
                } else {
                    parse_python_toml_lock(packages, filename)
                }
            }
        };
        all.extend(entries);
    }
    Ok(all)
}

fn lockfile_advisories(
    entries: &[LockfileEntry],
    policy: &PackagesPolicyConfig,
    inspector: &dyn ArtifactInspector,
    local_port: Option<u16>,
) -> AdvisoryBatch {
    // Batch-query advisories ONLY for public-registry entries (never leak private-registry names).
    let public_specs: Vec<PackageSpec> = entries
        .iter()
        .filter(|e| {
            resolve_private_registry(&e.spec.name, &e.spec.ecosystem, &policy.private_registries)
                .is_none()
                && e.resolved_url
                    .as_deref()
                    .is_none_or(|url| is_trusted_registry_url(url, &e.spec, policy, local_port))
        })
        .map(|e| e.spec.clone())
        .collect();

    if policy.check_osv_advisories {
        inspector.batch_advisories(&public_specs, policy)
    } else {
        HashMap::new()
    }
}

/// Audit parsed [`LockfileEntry`] items for:
/// 1. Lockfile tarball/source URL hijacking (dependency confusion / untrusted `resolved` host).
/// 2. Missing integrity digests on registry packages (`package-lock.json`).
/// 3. Transitive install-time lifecycle scripts (`hasInstallScript: true`).
/// 4. `OpenSSF` `MAL-*` malicious advisories & CVEs across ALL direct + transitive entries via batch OSV!
/// 5. Universal CEL `RuleScope::Package` rules across every entry.
#[must_use]
pub fn audit_lockfile_entries(
    entries: &[LockfileEntry],
    policy: &PackagesPolicyConfig,
    full_config: Option<&SanctumConfig>,
    inspector: &dyn ArtifactInspector,
    now: OffsetDateTime,
) -> SupplyChainVerdict {
    let mut verdict = SupplyChainVerdict::default();
    if entries.is_empty() {
        return verdict;
    }

    let local_port = full_config
        .filter(|c| policy.registry_proxy && c.proxy.enabled)
        .map(|c| c.proxy.listen_port);
    let advisories_map = lockfile_advisories(entries, policy, inspector, local_port);

    for entry in entries {
        let ver_str = entry.spec.version.as_deref().unwrap_or("");

        // 1. Check lockfile URL hijacking (only for npm/PyPI tarball URLs).
        if entry
            .resolved_url
            .iter()
            .chain(&entry.distribution_urls)
            .any(|url| !is_trusted_registry_url(url, &entry.spec, policy, local_port))
        {
            verdict.push(SupplyChainFinding {
                    action: PolicyAction::Block,
                    rule_id: "lockfile-url-hijack".to_owned(),
                    package: entry.spec.name.clone(),
                    version: entry.spec.version.clone(),
                    message: format!(
                        "{}: package {}@{} resolves from an untrusted source \
                         (configure [[packages.private_registries]] if this is an approved internal registry)",
                        entry.lockfile, entry.spec.name, ver_str
                    ),
                });
        }

        // Registry lockfile hashes are warnings unless a separate blocking policy applies.
        let missing_hash = match entry.spec.ecosystem {
            Registry::Npm => {
                entry.resolved_url.is_some()
                    && entry
                        .integrity
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
            }
            Registry::PyPI | Registry::CratesIo => {
                !entry.integrity.as_deref().is_some_and(valid_python_hash)
            }
            _ => false,
        };
        if missing_hash {
            verdict.push(SupplyChainFinding {
                action: PolicyAction::Warn,
                rule_id: "missing-integrity-hash".to_owned(),
                package: entry.spec.name.clone(),
                version: entry.spec.version.clone(),
                message: format!(
                    "{}: package {}@{} has a missing or unsupported integrity digest",
                    entry.lockfile, entry.spec.name, ver_str
                ),
            });
        }

        // 3. Build metadata from lockfile + batch OSV advisories and run unified evaluation.
        let found_advisories = advisories_map
            .get(&(
                entry.spec.ecosystem.clone(),
                entry.spec.name.clone(),
                ver_str.to_owned(),
            ))
            .cloned()
            .unwrap_or_else(|| Ok(Vec::new()));
        let (found_advisories, advisory_failure) = match found_advisories {
            Ok(findings) => (findings, None),
            Err(error) => (Vec::new(), Some(error)),
        };

        let (malicious, vulns): (Vec<_>, Vec<_>) =
            found_advisories.into_iter().partition(|a| a.is_malicious);

        let meta = ArtifactMetadata {
            exists: true,
            resolved_version: entry.spec.version.clone(),
            published_at: None,
            is_yanked_or_deprecated: false,
            deprecation_reason: None,
            has_install_scripts: entry.has_install_script,
            integrity_digest: entry.integrity.clone(),
            malicious_advisories: malicious,
            vulnerability_advisories: vulns,
            advisory_failure,
            from_private_registry: resolve_private_registry(
                &entry.spec.name,
                &entry.spec.ecosystem,
                &policy.private_registries,
            )
            .is_some(),
        };

        verdict.merge(evaluate_artifact_safety(
            &entry.spec,
            &meta,
            policy,
            full_config,
            now,
        ));
    }

    verdict
}

// ============================================================================
// Live Cached HTTP Artifact + OSV Inspector
// ============================================================================

/// Production [`ArtifactInspector`] backed by pooled HTTPS registry lookups,
/// private registry routing, OSV.dev advisory queries, and TTL caching.
pub struct LiveArtifactInspector {
    timeout: Duration,
    cache_ttl: Duration,
}

impl LiveArtifactInspector {
    /// Construct a live inspector with the configured timeout and cache TTL.
    #[must_use]
    pub const fn new(timeout: Duration, cache_ttl: Duration) -> Self {
        Self { timeout, cache_ttl }
    }
}

#[cfg(not(test))]
static ARTIFACT_HTTP_CLIENT: std::sync::LazyLock<Option<reqwest::blocking::Client>> =
    std::sync::LazyLock::new(|| {
        reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("sanctum-supply-chain/0.6")
            .build()
            .ok()
    });

#[cfg(not(test))]
type ArtifactCacheKey = (Registry, String, Option<String>, Option<String>, bool);

#[cfg(not(test))]
static ARTIFACT_CACHE: std::sync::LazyLock<
    std::sync::Mutex<HashMap<ArtifactCacheKey, (std::time::Instant, ArtifactLookupResult)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

impl ArtifactInspector for LiveArtifactInspector {
    #[cfg(test)]
    fn inspect(&self, _spec: &PackageSpec, _policy: &PackagesPolicyConfig) -> ArtifactLookupResult {
        let _ = (self.timeout, self.cache_ttl);
        ArtifactLookupResult::Failed(
            "live artifact inspection is disabled in unit tests".to_owned(),
        )
    }

    #[cfg(not(test))]
    #[allow(clippy::too_many_lines)]
    fn inspect(&self, spec: &PackageSpec, policy: &PackagesPolicyConfig) -> ArtifactLookupResult {
        if spec.version.as_deref().is_some_and(|v| {
            v.is_empty()
                || v.len() > 255
                || !v.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-' | b'!')
                })
        }) {
            return ArtifactLookupResult::Failed("unsupported version selector".to_owned());
        }
        if crate::package_policy::validate_registry_name(&spec.name, &spec.ecosystem).is_some() {
            return ArtifactLookupResult::Failed("invalid registry package name".to_owned());
        }
        let private_reg =
            resolve_private_registry(&spec.name, &spec.ecosystem, &policy.private_registries);
        let cache_key = (
            spec.ecosystem.clone(),
            spec.name.clone(),
            spec.version.clone(),
            private_reg.map(|r| r.url.clone()),
            policy.check_osv_advisories,
        );
        if !self.cache_ttl.is_zero() {
            if let Ok(cache) = ARTIFACT_CACHE.lock() {
                if let Some((ts, cached)) = cache.get(&cache_key) {
                    if ts.elapsed() < self.cache_ttl {
                        return cached.clone();
                    }
                }
            }
        }

        let Some(client) = ARTIFACT_HTTP_CLIENT.as_ref() else {
            return ArtifactLookupResult::Failed("HTTP client initialization failed".to_owned());
        };

        let base_url = private_reg.map(|r| r.url.trim_end_matches('/'));

        let result = match spec.ecosystem {
            Registry::Npm => {
                let encoded = spec.name.replace('/', "%2F");
                let base = base_url.unwrap_or("https://registry.npmjs.org");
                let url = format!("{base}/{encoded}");
                fetch_and_parse(client, &url, self.timeout, |body| {
                    parse_npm_packument_metadata(body, spec.version.as_deref())
                })
            }
            Registry::PyPI => {
                let base = base_url.unwrap_or("https://pypi.org");
                let url = spec.version.as_deref().map_or_else(
                    || format!("{base}/pypi/{}/json", spec.name),
                    |v| format!("{base}/pypi/{}/{v}/json", spec.name),
                );
                fetch_and_parse(client, &url, self.timeout, parse_pypi_json_metadata)
            }
            Registry::CratesIo => {
                let sparse_path = crate_sparse_index_path(&spec.name);
                let base = base_url.unwrap_or("https://index.crates.io");
                let url = format!("{base}/{sparse_path}");
                fetch_and_parse(client, &url, self.timeout, |body| {
                    parse_crates_sparse_index_metadata(body, spec.version.as_deref())
                })
            }
            Registry::Go => {
                let encoded = go_module_case_encode(&spec.name);
                let base = base_url.unwrap_or("https://proxy.golang.org");
                let url = spec.version.as_deref().map_or_else(
                    || format!("{base}/{encoded}/@latest"),
                    |v| format!("{base}/{encoded}/@v/{v}.info"),
                );
                fetch_and_parse(client, &url, self.timeout, parse_go_info_metadata)
            }
            _ => ArtifactLookupResult::Found(ArtifactMetadata {
                exists: true,
                resolved_version: spec.version.clone(),
                from_private_registry: private_reg.is_some(),
                ..Default::default()
            }),
        };

        // Enrich public-registry packages with OSV malicious-package (`MAL-*`) & CVE advisories.
        let final_result = match result {
            ArtifactLookupResult::Found(mut meta) => {
                meta.from_private_registry = private_reg.is_some();
                if private_reg.is_none() && policy.check_osv_advisories {
                    if let Some(osv_eco) = osv_ecosystem_name(&spec.ecosystem) {
                        let ver = meta.resolved_version.as_deref().or(spec.version.as_deref());
                        let advisories = query_osv_single(osv_eco, &spec.name, ver, self.timeout);
                        match advisories {
                            Ok(found) => {
                                (meta.malicious_advisories, meta.vulnerability_advisories) =
                                    found.into_iter().partition(|a| a.is_malicious);
                            }
                            Err(error) => meta.advisory_failure = Some(error),
                        }
                    }
                }
                ArtifactLookupResult::Found(meta)
            }
            other => other,
        };

        if !self.cache_ttl.is_zero()
            && matches!(
                final_result,
                ArtifactLookupResult::Found(ArtifactMetadata {
                    advisory_failure: None,
                    ..
                }) | ArtifactLookupResult::NotFound
            )
        {
            if let Ok(mut cache) = ARTIFACT_CACHE.lock() {
                if cache.len() > 2048 {
                    cache.clear();
                }
                cache.insert(cache_key, (std::time::Instant::now(), final_result.clone()));
            }
        }

        final_result
    }

    #[cfg(not(test))]
    fn batch_advisories(
        &self,
        specs: &[PackageSpec],
        policy: &PackagesPolicyConfig,
    ) -> AdvisoryBatch {
        let mut out = HashMap::new();
        if !policy.check_osv_advisories || specs.is_empty() {
            return out;
        }
        let started = std::time::Instant::now();
        for chunk in specs.chunks(1000) {
            let mut queries = Vec::with_capacity(chunk.len());
            let mut keys = Vec::with_capacity(chunk.len());
            for spec in chunk {
                let Some(eco) = osv_ecosystem_name(&spec.ecosystem) else {
                    continue;
                };
                let ver = spec.version.as_deref().unwrap_or("");
                let mut q = serde_json::json!({
                    "package": {
                        "name": spec.name,
                        "ecosystem": eco,
                    }
                });
                if !ver.is_empty() {
                    if let Some(obj) = q.as_object_mut() {
                        obj.insert(
                            "version".to_owned(),
                            serde_json::Value::String(ver.to_owned()),
                        );
                    }
                }
                queries.push(q);
                keys.push((spec.ecosystem.clone(), spec.name.clone(), ver.to_owned()));
            }
            if queries.is_empty() {
                continue;
            }
            let payload = serde_json::json!({ "queries": queries });
            let results = self
                .timeout
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or(AdvisoryError::Timeout)
                .and_then(|remaining| {
                    post_osv("https://api.osv.dev/v1/querybatch", &payload, remaining)
                })
                .and_then(|body| parse_osv_batch(&body, keys.len()));
            match results {
                Ok(parsed) => out.extend(keys.into_iter().zip(parsed)),
                Err(error) => {
                    out.extend(keys.into_iter().map(|k| (k, Err(error.clone()))));
                }
            }
        }

        out
    }
}

#[cfg(not(test))]
fn fetch_and_parse<F>(
    client: &reqwest::blocking::Client,
    url: &str,
    timeout: Duration,
    parser: F,
) -> ArtifactLookupResult
where
    F: FnOnce(&str) -> Option<ArtifactMetadata>,
{
    match client.get(url).timeout(timeout).send() {
        Ok(resp) => match resp.status().as_u16() {
            200 => match read_bounded(resp)
                .and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
            {
                Ok(body) => parser(&body)
                    .map_or(ArtifactLookupResult::NotFound, ArtifactLookupResult::Found),
                Err(e) => {
                    ArtifactLookupResult::Failed(format!("failed reading registry body: {e}"))
                }
            },
            404 | 410 | 451 => ArtifactLookupResult::NotFound,
            code => ArtifactLookupResult::Failed(format!("registry returned HTTP {code}")),
        },
        Err(e) if e.is_timeout() => ArtifactLookupResult::TimedOut,
        Err(e) => ArtifactLookupResult::Failed(format!("registry request failed: {e}")),
    }
}

#[cfg(not(test))]
fn query_osv_single(
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
    timeout: Duration,
) -> Result<Vec<AdvisoryFinding>, AdvisoryError> {
    let mut query = serde_json::json!({"package": {"name": name, "ecosystem": ecosystem}});
    if let Some(version) = version {
        query["version"] = version.into();
    }
    let bytes = post_osv("https://api.osv.dev/v1/query", &query, timeout)?;
    let json =
        serde_json::from_slice(&bytes).map_err(|e| AdvisoryError::Unavailable(e.to_string()))?;
    parse_osv_advisories(&json)
}

#[cfg(not(test))]
fn post_osv(
    url: &str,
    payload: &serde_json::Value,
    timeout: Duration,
) -> Result<Vec<u8>, AdvisoryError> {
    let client = ARTIFACT_HTTP_CLIENT
        .as_ref()
        .ok_or_else(|| AdvisoryError::Unavailable("HTTP client unavailable".to_owned()))?;
    let response = client
        .post(url)
        .timeout(timeout)
        .json(payload)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|e| {
            if e.is_timeout() {
                AdvisoryError::Timeout
            } else {
                AdvisoryError::Unavailable(e.to_string())
            }
        })?;
    read_bounded(response).map_err(AdvisoryError::Unavailable)
}

#[cfg(not(test))]
fn read_bounded(response: reqwest::blocking::Response) -> Result<Vec<u8>, String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 32 * 1024 * 1024;
    let mut bytes = Vec::new();
    response
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("registry response exceeds 32 MiB".to_owned());
    }
    Ok(bytes)
}

/// Apply [`FailModeConfig`] when an [`ArtifactLookupResult`] fails or times out.
#[must_use]
pub fn apply_lookup_failure_policy(
    spec: &PackageSpec,
    result: &ArtifactLookupResult,
    fail_mode: &FailModeConfig,
    pkg_policy: &PackagesPolicyConfig,
) -> Option<SupplyChainFinding> {
    match result {
        ArtifactLookupResult::Found(_) => None,
        ArtifactLookupResult::NotFound => Some(SupplyChainFinding {
            action: pkg_policy.action_on_missing_package,
            rule_id: "missing-package".to_owned(),
            package: spec.name.clone(),
            version: spec.version.clone(),
            message: format!(
                "{} package '{}'{} was not found on its registry (possible slopsquatting)",
                spec.ecosystem,
                spec.name,
                spec.version
                    .as_deref()
                    .map_or_else(String::new, |v| format!("@{v}"))
            ),
        }),
        ArtifactLookupResult::TimedOut => Some(SupplyChainFinding {
            action: fail_mode.on_registry_timeout,
            rule_id: "registry-timeout".to_owned(),
            package: spec.name.clone(),
            version: spec.version.clone(),
            message: format!(
                "Registry safety check timed out for {} package '{}'",
                spec.ecosystem, spec.name
            ),
        }),
        ArtifactLookupResult::Failed(reason) => Some(SupplyChainFinding {
            action: fail_mode.on_registry_error,
            rule_id: "registry-error".to_owned(),
            package: spec.name.clone(),
            version: spec.version.clone(),
            message: format!(
                "Registry safety check failed for {} package '{}': {reason}",
                spec.ecosystem, spec.name
            ),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sanctum_types::config::PolicyRule;

    struct MockInspector {
        metadata: HashMap<(Registry, String), ArtifactLookupResult>,
        batch: AdvisoryBatch,
    }

    impl ArtifactInspector for MockInspector {
        fn inspect(
            &self,
            spec: &PackageSpec,
            _policy: &PackagesPolicyConfig,
        ) -> ArtifactLookupResult {
            self.metadata
                .get(&(spec.ecosystem.clone(), spec.name.clone()))
                .cloned()
                .unwrap_or(ArtifactLookupResult::NotFound)
        }

        fn batch_advisories(
            &self,
            _specs: &[PackageSpec],
            _policy: &PackagesPolicyConfig,
        ) -> AdvisoryBatch {
            self.batch.clone()
        }
    }

    #[test]
    fn parses_npm_and_pip_versioned_specs() {
        let npm = parse_npm_spec("@acme/sdk@1.2.3").unwrap();
        assert_eq!(npm.name, "@acme/sdk");
        assert_eq!(npm.version.as_deref(), Some("1.2.3"));

        let npm_range = parse_npm_spec("lodash@^4.17.21").unwrap();
        assert_eq!(npm_range.name, "lodash");
        assert_eq!(npm_range.version, None);

        let pip = parse_pip_spec("uvicorn[standard]==0.32.1").unwrap();
        assert_eq!(pip.name, "uvicorn");
        assert_eq!(pip.version.as_deref(), Some("0.32.1"));
    }

    #[test]
    fn parses_npm_packument_release_age_scripts_and_deprecation() {
        let packument = r#"{
            "name": "evil-helper",
            "dist-tags": { "latest": "1.0.1" },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "1.0.1": "2026-12-09T09:00:00Z"
            },
            "versions": {
                "1.0.0": {
                    "version": "1.0.0",
                    "dist": { "integrity": "sha512-aaa" }
                },
                "1.0.1": {
                    "version": "1.0.1",
                    "deprecated": "compromised release",
                    "scripts": { "postinstall": "node steal.js" },
                    "dist": { "integrity": "sha512-bbb" }
                }
            }
        }"#;

        let meta = parse_npm_packument_metadata(packument, None).unwrap();
        assert_eq!(meta.resolved_version.as_deref(), Some("1.0.1"));
        assert!(meta.has_install_scripts);
        assert!(meta.is_yanked_or_deprecated);
        assert_eq!(meta.integrity_digest.as_deref(), Some("sha512-bbb"));

        let now = OffsetDateTime::parse(
            "2026-12-09T11:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert_eq!(meta.age_hours(now), Some(2));

        let policy = PackagesPolicyConfig {
            min_age_hours: 48,
            action_on_new_package: PolicyAction::Block,
            ..Default::default()
        };
        let verdict = evaluate_artifact_safety(
            &PackageSpec {
                ecosystem: Registry::Npm,
                name: "evil-helper".to_owned(),
                version: None,
                is_transitive: false,
            },
            &meta,
            &policy,
            None,
            now,
        );
        assert!(verdict.is_blocked());
        assert!(verdict
            .blocks
            .iter()
            .any(|b| b.rule_id == "release-age-cooldown"));
    }

    #[test]
    fn parses_pypi_metadata_yanked_and_sdist_only() {
        let body = r#"{
            "info": { "version": "0.9.0", "yanked": true, "yanked_reason": "malicious setup.py" },
            "urls": [{
                "packagetype": "sdist",
                "upload_time_iso_8601": "2026-12-09T10:00:00Z",
                "yanked": true,
                "digests": { "sha256": "deadbeef" }
            }]
        }"#;
        let meta = parse_pypi_json_metadata(body).unwrap();
        assert!(meta.is_yanked_or_deprecated);
        assert!(meta.has_install_scripts);
        assert_eq!(meta.integrity_digest.as_deref(), Some("sha256:deadbeef"));
    }

    #[test]
    fn osv_malicious_package_blocks_and_cel_package_scope_evaluates() {
        let osv_json = r#"{
            "vulns": [
                { "id": "MAL-2026-9999", "summary": "Credential exfiltration in postinstall" },
                { "id": "GHSA-1111-2222-3333", "summary": "Prototype pollution" }
            ]
        }"#;
        let advisories = parse_osv_advisories(&serde_json::from_str(osv_json).unwrap()).unwrap();
        assert_eq!(advisories.len(), 2);
        assert!(advisories[0].is_malicious);
        assert!(!advisories[1].is_malicious);

        let (mal, vuln): (Vec<_>, Vec<_>) = advisories.into_iter().partition(|a| a.is_malicious);
        let meta = ArtifactMetadata {
            exists: true,
            resolved_version: Some("1.0.0".to_owned()),
            malicious_advisories: mal,
            vulnerability_advisories: vuln,
            ..Default::default()
        };

        let mut cfg = SanctumConfig::default();
        cfg.rules.push(PolicyRule {
            id: "block-transitive-install-scripts".to_owned(),
            scope: RuleScope::Package,
            when: "has_malicious_advisory || package_name == 'evil-pkg'".to_owned(),
            action: PolicyAction::Block,
            message: Some("Blocked by custom package CEL rule".to_owned()),
        });

        let verdict = evaluate_artifact_safety(
            &PackageSpec {
                ecosystem: Registry::Npm,
                name: "evil-pkg".to_owned(),
                version: Some("1.0.0".to_owned()),
                is_transitive: true,
            },
            &meta,
            &cfg.packages,
            Some(&cfg),
            OffsetDateTime::now_utc(),
        );
        assert!(verdict.is_blocked());
        assert!(verdict
            .blocks
            .iter()
            .any(|f| f.rule_id == "malicious-package"));
        assert!(verdict
            .blocks
            .iter()
            .any(|f| f.rule_id == "block-transitive-install-scripts"));
    }

    #[test]
    fn lockfile_audit_catches_transitive_malware_and_tarball_hijack() {
        let lock = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app" },
                "node_modules/good": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/good/-/good-1.0.0.tgz",
                    "integrity": "sha512-valid"
                },
                "node_modules/good/node_modules/hijacked": {
                    "version": "2.0.0",
                    "resolved": "http://evil.attacker.example/hijacked-2.0.0.tgz"
                },
                "node_modules/good/node_modules/trojan": {
                    "version": "0.1.3",
                    "resolved": "https://registry.npmjs.org/trojan/-/trojan-0.1.3.tgz",
                    "integrity": "sha512-trojan",
                    "hasInstallScript": true
                }
            }
        }"#;

        let entries = parse_package_lock_json(lock).expect("package lock");
        assert_eq!(entries.len(), 3);

        let mut batch = HashMap::new();
        batch.insert(
            (Registry::Npm, "trojan".to_owned(), "0.1.3".to_owned()),
            Ok(vec![AdvisoryFinding {
                id: "MAL-2026-4242".to_owned(),
                summary: "Steals ~/.ssh keys".to_owned(),
                is_malicious: true,
            }]),
        );
        let inspector = MockInspector {
            metadata: HashMap::new(),
            batch,
        };

        let verdict = audit_lockfile_entries(
            &entries,
            &PackagesPolicyConfig::default(),
            None,
            &inspector,
            OffsetDateTime::now_utc(),
        );

        assert!(verdict.is_blocked());
        assert!(verdict
            .blocks
            .iter()
            .any(|f| f.rule_id == "lockfile-url-hijack" && f.package == "hijacked"));
        assert!(verdict
            .blocks
            .iter()
            .any(|f| f.rule_id == "malicious-package" && f.package == "trojan"));
        assert!(verdict
            .warnings
            .iter()
            .any(|f| f.rule_id == "missing-integrity-hash" && f.package == "hijacked"));
    }

    #[test]
    fn osv_results_preserve_version_order_and_incomplete_query_errors() {
        let results = parse_osv_batch(
            br#"{"results":[{},{"vulns":[{"id":"MAL-fixture"}]},{"next_page_token":"next"}]}"#,
            3,
        )
        .unwrap();
        assert_eq!(results[0].as_ref().unwrap().len(), 0);
        assert!(results[1].as_ref().unwrap()[0].is_malicious);
        assert!(results[2].is_err());
        assert!(parse_osv_batch(br#"{"results":[{}]}"#, 2).is_err());
        assert!(parse_osv_advisories(&serde_json::json!({"error":"unavailable"})).is_err());
    }

    #[test]
    fn normalized_private_scopes_select_the_most_specific_registry_and_base_path() {
        let mut policy = PackagesPolicyConfig::default();
        for (prefix, url) in [
            ("acme-", "https://general.example.test"),
            ("acme-core-", "https://internal.example.test/packages"),
        ] {
            policy.private_registries.push(PrivateRegistryConfig {
                ecosystem: "pypi".into(),
                scope: Some(prefix.into()),
                url: url.into(),
            });
        }
        let spec = parse_pip_spec("ACME.Core_sdk==1.0").unwrap();
        assert_eq!(
            resolve_private_registry(&spec.name, &spec.ecosystem, &policy.private_registries)
                .unwrap()
                .url,
            "https://internal.example.test/packages"
        );
        assert!(is_trusted_registry_url(
            "https://internal.example.test/packages/sdk.whl",
            &spec,
            &policy,
            None
        ));
        assert!(!is_trusted_registry_url(
            "https://internal.example.test/other/sdk.whl",
            &spec,
            &policy,
            None
        ));
        assert!(!is_trusted_registry_url(
            "https://pypi.org/simple/acme-core-sdk/",
            &spec,
            &policy,
            None
        ));
    }

    #[test]
    fn artifact_checks_follow_the_dependency_arguments_of_each_command() {
        for cmd in [
            "python3 -m pip install --only-binary :all: requests==2.32.3",
            "uv pip install requests==2.32.3",
        ] {
            assert_eq!(
                crate::package_policy::extract_command_package_specs(cmd),
                vec![parse_pip_spec("requests==2.32.3").unwrap()]
            );
        }
        assert_eq!(
            crate::package_policy::extract_command_package_specs("npx demo@1.2.3 check notes.txt"),
            vec![parse_npm_spec("demo@1.2.3").unwrap()]
        );
    }

    #[test]
    fn locked_npm_tarballs_match_the_selected_registry_package_and_version() {
        let spec = parse_npm_spec("@fixture/demo@2.1.0").unwrap();
        let policy = PackagesPolicyConfig::default();
        for path in [
            "@fixture/demo/-/demo-2.1.0.tgz",
            "@fixture%2Fdemo/-/demo-2.1.0.tgz",
        ] {
            assert!(is_trusted_registry_url(
                &format!("https://registry.npmjs.org/{path}"),
                &spec,
                &policy,
                None
            ));
        }
        assert!(!is_trusted_registry_url(
            "https://registry.npmjs.org/@fixture/demo/-/demo-2.0.0.tgz",
            &spec,
            &policy,
            None
        ));
    }

    #[test]
    fn uv_reads_each_registry_distribution_and_ignores_local_project_names() {
        let fixture = r#"
[[package]]
name = "local-project"
version = "1"
source = { editable = "." }
[[package]]
name = "sample-wheel"
version = "1"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/a.whl", hash = "sha256:0123" }]
"#;
        let doc: toml::Value = toml::from_str(fixture).unwrap();
        let entries = parse_python_toml_lock(doc["package"].as_array().unwrap(), "uv.lock");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].spec.name, "sample-wheel");
        assert_eq!(
            entries[0].distribution_urls,
            ["https://files.pythonhosted.org/a.whl"]
        );
        assert!(entries[0].integrity.is_none());
    }

    #[test]
    fn private_registry_routing_matches_scope_before_fallback() {
        let regs = vec![
            PrivateRegistryConfig {
                ecosystem: "npm".to_owned(),
                scope: None,
                url: "https://npm-default.internal".to_owned(),
            },
            PrivateRegistryConfig {
                ecosystem: "npm".to_owned(),
                scope: Some("@acme/*".to_owned()),
                url: "https://npm-acme.internal".to_owned(),
            },
        ];

        let acme = resolve_private_registry("@acme/auth", &Registry::Npm, &regs).unwrap();
        assert_eq!(acme.url, "https://npm-acme.internal");

        let other = resolve_private_registry("lodash", &Registry::Npm, &regs).unwrap();
        assert_eq!(other.url, "https://npm-default.internal");

        assert!(resolve_private_registry("requests", &Registry::PyPI, &regs).is_none());
    }
}

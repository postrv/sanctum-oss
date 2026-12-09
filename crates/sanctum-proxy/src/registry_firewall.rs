//! Registry-boundary Package Firewall for npm and `PyPI` (`http://127.0.0.1:<port>/registry/...`).
//!
//! Checks package metadata and npm tarballs requested through this listener
//! at the package-manager registry boundary — without expanding Sanctum's TLS MITM CA
//! `NameConstraints` beyond LLM API hosts:
//!
//! - **`/registry/npm/<pkg>`** (`npm_config_registry` / `YARN_NPM_REGISTRY_SERVER`):
//!   Fetches upstream npm packument metadata, queries OSV for `OpenSSF` Malicious Packages
//!   (`MAL-*`), enforces `packages.min_age_hours` cooldown, deprecation/typosquat rules,
//!   and `RuleScope::Package` CEL policies, strips unsafe versions (or blocks with HTTP
//!   `403 Forbidden`), and rewrites `dist.tarball` URLs back through Sanctum.
//! - **`/registry/npm/<pkg>/-/<tarball>.tgz`**:
//!   Verifies safety before delivering any tarball bytes to the package manager.
//! - **`/registry/pypi/simple/<pkg>/`** (`PIP_INDEX_URL` / `UV_DEFAULT_INDEX`):
//!   Fetches `PyPI` JSON metadata, checks OSV `MAL-*` advisories, enforces `min_age_hours`,
//!   strips yanked releases and (when `sentinel.pip.require_binary_only = true`) source
//!   distributions (`sdist`), and serves a PEP 503 Simple Repository index with `#sha256=`
//!   digests preserved (or returns `403 Forbidden`).

use base64::Engine;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{HashMap, HashSet};

use sanctum_firewall::package_policy::{detect_likely_typosquat, Registry};
use sanctum_firewall::supply_chain::{
    evaluate_artifact_safety, parse_osv_batch, resolve_private_registry, AdvisoryError,
    AdvisoryFinding, ArtifactMetadata, PackageSpec,
};
use sanctum_types::config::SanctumConfig;
use time::OffsetDateTime;

use crate::error::ProxyError;
use crate::handler::{HandlerState, ProxyResponse};

/// Optional upstream base-URL overrides for deterministic offline integration testing.
#[derive(Debug, Clone)]
pub struct RegistryUpstreamOverride {
    /// Override for npm registry base URL (e.g. `http://127.0.0.1:<port>`).
    pub npm_base_url: Option<String>,
    /// Override for `PyPI` base URL (e.g. `http://127.0.0.1:<port>`).
    pub pypi_base_url: Option<String>,
    /// Override for OSV API URL (e.g. `http://127.0.0.1:<port>/v1/querybatch`).
    pub osv_query_url: Option<String>,
}

/// Dispatch an HTTP request targeting `/registry/...`.
///
/// # Errors
///
/// Returns `ProxyError` on invalid paths, blocked packages, or upstream registry errors.
pub async fn handle_registry_request(
    state: &HandlerState,
    method: &str,
    path: &str,
    local_port: u16,
) -> Result<ProxyResponse, ProxyError> {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return Err(ProxyError::MethodNotAllowed {
            method: format!("{method} (registry firewall permits GET/HEAD only)"),
        });
    }

    if path.contains("..") || path.contains('\\') || path.contains('\0') {
        return Err(ProxyError::InvalidPath {
            reason: "invalid path traversal in registry request".to_owned(),
        });
    }

    if let Some(rest) = path.strip_prefix("/registry/npm/") {
        return handle_npm_registry(state, rest, local_port).await;
    }

    if let Some(rest) = path.strip_prefix("/registry/pypi/") {
        return handle_pypi_registry(state, rest).await;
    }

    Err(ProxyError::InvalidPath {
        reason: format!("unknown registry firewall route: {path}"),
    })
}

/// Return a `403 Forbidden` JSON response explaining why the registry firewall blocked a package.
fn forbidden_response(reason: &str) -> ProxyResponse {
    let body = serde_json::json!({
        "error": format!("Sanctum Registry Firewall blocked request: {reason}")
    })
    .to_string();
    ProxyResponse {
        status: 403,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.into_bytes(),
    }
}

/// Percent-decode `%2f`/`%2F` for scoped npm package names (`@scope%2fpkg` -> `@scope/pkg`).
fn decode_npm_package_name(raw: &str) -> String {
    raw.replace("%2f", "/").replace("%2F", "/")
}

fn is_valid_npm_name(name: &str) -> bool {
    let segment = |s: &str| {
        !s.is_empty()
            && !s.starts_with(['.', '-'])
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    };
    name.len() <= 214
        && name.strip_prefix('@').map_or_else(
            || segment(name),
            |scoped| {
                scoped
                    .split_once('/')
                    .is_some_and(|(scope, pkg)| segment(scope) && segment(pkg))
            },
        )
}

fn is_valid_pypi_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

const METADATA_LIMIT: usize = 32 * 1024 * 1024;
const TARBALL_LIMIT: usize = 64 * 1024 * 1024;
type VersionAdvisories = HashMap<String, Result<Vec<AdvisoryFinding>, AdvisoryError>>;

async fn read_bounded(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| ProxyError::Upstream(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(ProxyError::Upstream(format!(
                "registry response exceeds {limit} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Query the ordered OSV batch endpoint with exact release versions. Affected releases can
/// then be removed while allowing unaffected versions of the same package.
async fn fetch_osv_advisories(
    state: &HandlerState,
    ecosystem: &str,
    name: &str,
    versions: &[&str],
    private: bool,
) -> Result<VersionAdvisories, ProxyError> {
    let config = state.egress_policy.config();
    let mut found = HashMap::new();
    if private || !config.packages.check_osv_advisories {
        return Ok(found);
    }
    let endpoint = state
        .registry_override
        .as_ref()
        .and_then(|o| o.osv_query_url.as_deref())
        .unwrap_or("https://api.osv.dev/v1/querybatch");
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_millis(config.ai_firewall.package_check_timeout_ms);
    for batch in versions.chunks(1000) {
        let queries: Vec<_> = batch.iter().map(|v| serde_json::json!({"package": { "ecosystem": ecosystem, "name": name }, "version": v})).collect();
        let query = async {
            let response = state
                .client
                .post(endpoint)
                .json(&serde_json::json!({"queries": queries}))
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|e| {
                    if e.is_timeout() {
                        AdvisoryError::Timeout
                    } else {
                        AdvisoryError::Unavailable(e.to_string())
                    }
                })?;
            let body = read_bounded(response, METADATA_LIMIT)
                .await
                .map_err(|e| AdvisoryError::Unavailable(e.to_string()))?;
            parse_osv_batch(&body, batch.len())
        };
        let result = tokio::time::timeout_at(deadline, query)
            .await
            .unwrap_or(Err(AdvisoryError::Timeout));
        let results = match result {
            Ok(results) => results,
            Err(error) => {
                // An HTTP resolver cannot prompt. Require a complete answer for Block and Ask.
                if requires_approval_or_denial(error.action(&config.fail_mode)) {
                    return Err(ProxyError::Upstream(error.to_string()));
                }
                tracing::warn!(%error, "proceeding under registry failure policy");
                continue;
            }
        };
        found.extend(batch.iter().map(|v| (*v).to_owned()).zip(results));
    }
    Ok(found)
}

const fn requires_approval_or_denial(action: sanctum_types::config::PolicyAction) -> bool {
    use sanctum_types::config::PolicyAction;
    matches!(
        action,
        PolicyAction::Ask | PolicyAction::Block | PolicyAction::Quarantine | PolicyAction::Redact
    )
}

fn attach_advisories(meta: &mut ArtifactMetadata, version: &str, advisories: &VersionAdvisories) {
    match advisories.get(version) {
        Some(Ok(items)) => {
            (meta.malicious_advisories, meta.vulnerability_advisories) =
                items.iter().cloned().partition(|a| a.is_malicious);
        }
        Some(Err(error)) => meta.advisory_failure = Some(error.clone()),
        None => {}
    }
}

fn matches_integrity(bytes: &[u8], sri: &str) -> bool {
    // SRI selects the strongest advertised algorithm when several hashes are present.
    for algorithm in ["sha512", "sha384", "sha256"] {
        let mut digests = sri
            .split_whitespace()
            .filter_map(|token| token.split_once('-'))
            .filter(|(alg, _)| *alg == algorithm)
            .map(|(_, value)| value)
            .peekable();
        if digests.peek().is_some() {
            let digest = match algorithm {
                "sha512" => Sha512::digest(bytes).to_vec(),
                "sha384" => Sha384::digest(bytes).to_vec(),
                _ => Sha256::digest(bytes).to_vec(),
            };
            return digests.any(|d| {
                base64::engine::general_purpose::STANDARD
                    .decode(d)
                    .is_ok_and(|expected| expected == digest)
            });
        }
    }
    false
}

#[allow(clippy::too_many_lines)]
async fn handle_npm_registry(
    state: &HandlerState,
    subpath: &str,
    local_port: u16,
) -> Result<ProxyResponse, ProxyError> {
    let subpath = subpath.trim_matches('/');
    let (raw_pkg, tarball) = subpath
        .split_once("/-/")
        .map_or((subpath, None), |(pkg, file)| (pkg, Some(file)));
    let name = decode_npm_package_name(raw_pkg);
    if !is_valid_npm_name(&name) {
        return Err(ProxyError::InvalidPath {
            reason: "invalid npm package name".to_owned(),
        });
    }
    let config = state.egress_policy.config();
    if requires_approval_or_denial(config.packages.action_on_typosquat) {
        if let Some(target) = detect_likely_typosquat(&name, &Registry::Npm) {
            return Ok(forbidden_response(&format!(
                "npm package '{name}' resembles popular package '{target}'"
            )));
        }
    }
    let private =
        resolve_private_registry(&name, &Registry::Npm, &config.packages.private_registries);
    let base = private
        .map(|r| r.url.as_str())
        .or_else(|| {
            state
                .registry_override
                .as_ref()
                .and_then(|r| r.npm_base_url.as_deref())
        })
        .unwrap_or("https://registry.npmjs.org")
        .trim_end_matches('/');
    let encoded = name.replace('/', "%2F");
    let resp = state
        .client
        .get(format!("{base}/{encoded}"))
        .send()
        .await
        .map_err(|e| ProxyError::Upstream(e.to_string()))?;
    let status = resp.status().as_u16();
    let body = read_bounded(resp, METADATA_LIMIT).await?;
    if status != 200 {
        return Ok(ProxyResponse {
            status,
            headers: vec![],
            body,
        });
    }
    let json: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| ProxyError::Upstream("invalid npm JSON".into()))?;
    let versions = json
        .get("versions")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| ProxyError::Upstream("npm metadata lacks versions".into()))?;
    if let Some(file) = tarball {
        let unscoped = name.rsplit('/').next().unwrap_or(&name);
        let Some(ver) = file
            .strip_prefix(unscoped)
            .and_then(|s| s.strip_prefix('-'))
            .and_then(|s| s.strip_suffix(".tgz"))
            .filter(|s| semver::Version::parse(s).is_ok())
        else {
            return Err(ProxyError::InvalidPath {
                reason: "invalid npm tarball filename".into(),
            });
        };
        let Some(release) = versions.get(ver) else {
            return Ok(forbidden_response(
                "npm release absent from registry metadata",
            ));
        };
        let advisories =
            fetch_osv_advisories(state, "npm", &name, &[ver], private.is_some()).await?;
        if let Some(reason) = npm_block_reason(
            &name,
            ver,
            release,
            &json["time"][ver],
            &advisories,
            config,
            OffsetDateTime::now_utc(),
        ) {
            return Ok(forbidden_response(&reason));
        }
        let Some(integrity) = release["dist"]["integrity"].as_str() else {
            return Ok(forbidden_response("npm release lacks SRI integrity"));
        };
        let resp = state
            .client
            .get(format!("{base}/{name}/-/{file}"))
            .send()
            .await
            .map_err(|e| ProxyError::Upstream(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = read_bounded(resp, TARBALL_LIMIT).await?;
        if status == 200 && !matches_integrity(&body, integrity) {
            return Ok(forbidden_response(
                "npm tarball integrity verification failed",
            ));
        }
        return Ok(ProxyResponse {
            status,
            headers: vec![("content-type".into(), "application/octet-stream".into())],
            body,
        });
    }
    let all_versions = versions.keys().map(String::as_str).collect::<Vec<_>>();
    let advisories =
        fetch_osv_advisories(state, "npm", &name, &all_versions, private.is_some()).await?;
    filter_and_rewrite_npm_packument(
        &name,
        json,
        &advisories,
        config,
        local_port,
        OffsetDateTime::now_utc(),
    )
}

#[allow(clippy::too_many_arguments)]
fn npm_block_reason(
    name: &str,
    ver: &str,
    release: &serde_json::Value,
    time: &serde_json::Value,
    advisories: &VersionAdvisories,
    config: &SanctumConfig,
    now: OffsetDateTime,
) -> Option<String> {
    let published_at = time.as_str().and_then(|ts| {
        OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339).ok()
    });
    if published_at.is_none()
        && config.packages.min_age_hours > 0
        && requires_approval_or_denial(config.packages.action_on_new_package)
    {
        return Some(format!("no publication timestamp for {name}@{ver}"));
    }
    let deprecation = release["deprecated"]
        .as_str()
        .filter(|s| !s.trim().is_empty());
    let mut meta = ArtifactMetadata {
        exists: true,
        resolved_version: Some(ver.to_owned()),
        published_at,
        is_yanked_or_deprecated: deprecation.is_some(),
        deprecation_reason: deprecation.map(str::to_owned),
        has_install_scripts: ["preinstall", "install", "postinstall", "prepare"]
            .iter()
            .any(|k| {
                release["scripts"][*k]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty())
            }),
        integrity_digest: release["dist"]["integrity"].as_str().map(str::to_owned),
        ..Default::default()
    };
    attach_advisories(&mut meta, ver, advisories);
    let spec = PackageSpec {
        ecosystem: Registry::Npm,
        name: name.to_owned(),
        version: Some(ver.to_owned()),
        is_transitive: true,
    };
    let verdict = evaluate_artifact_safety(&spec, &meta, &config.packages, Some(config), now);
    verdict
        .blocks
        .into_iter()
        .chain(verdict.asks)
        .next()
        .map(|f| f.message)
}

/// Filter unsafe versions from an npm packument and rewrite `dist.tarball` URLs
/// to point back through Sanctum's local registry firewall.
#[allow(clippy::too_many_lines)]
pub(crate) fn filter_and_rewrite_npm_packument(
    pkg_name: &str,
    mut json: serde_json::Value,
    advisories: &VersionAdvisories,
    config: &SanctumConfig,
    local_port: u16,
    now: OffsetDateTime,
) -> Result<ProxyResponse, ProxyError> {
    let time_map: serde_json::Map<String, serde_json::Value> = json
        .get("time")
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut blocked_reasons: Vec<String> = Vec::new();
    let mut kept_versions: Vec<String> = Vec::new();
    let encoded_pkg = pkg_name.replace('/', "%2F");

    if let Some(versions) = json
        .get_mut("versions")
        .and_then(serde_json::Value::as_object_mut)
    {
        let mut to_remove = Vec::new();

        for (ver, ver_obj) in versions.iter_mut() {
            if let Some(reason) = npm_block_reason(
                pkg_name,
                ver,
                ver_obj,
                time_map.get(ver).unwrap_or(&serde_json::Value::Null),
                advisories,
                config,
                now,
            ) {
                to_remove.push(ver.clone());
                if blocked_reasons.len() < 3 {
                    blocked_reasons.push(reason);
                }
            } else {
                kept_versions.push(ver.clone());
                // Rewrite `dist.tarball` so the actual `.tgz` download routes through Sanctum!
                if let Some(dist) = ver_obj
                    .get_mut("dist")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    if let Some(orig_tarball) =
                        dist.get("tarball").and_then(serde_json::Value::as_str)
                    {
                        if let Some(filename) = orig_tarball.rsplit('/').next() {
                            let rewritten = format!(
                                "http://127.0.0.1:{local_port}/registry/npm/{encoded_pkg}/-/{filename}"
                            );
                            dist.insert("tarball".to_owned(), serde_json::Value::String(rewritten));
                        }
                    }
                }
            }
        }

        for ver in &to_remove {
            versions.remove(ver);
        }

        if versions.is_empty() && !blocked_reasons.is_empty() {
            return Ok(forbidden_response(&blocked_reasons.join("; ")));
        }
    }

    // Keep `dist-tags` pointing only to versions that survived policy filtering.
    let kept_set: HashSet<&str> = kept_versions.iter().map(String::as_str).collect();
    if let Some(tags) = json
        .get_mut("dist-tags")
        .and_then(serde_json::Value::as_object_mut)
    {
        let fallback_latest = kept_versions
            .iter()
            .filter_map(|v| semver::Version::parse(v).ok())
            .filter(|v| v.pre.is_empty())
            .max()
            .map(|v| v.to_string());
        let mut stale_tags = Vec::new();
        for (tag, val) in tags.iter_mut() {
            let survives = val.as_str().is_some_and(|v| kept_set.contains(v));
            if !survives {
                if tag == "latest" {
                    if let Some(ref fb) = fallback_latest {
                        *val = serde_json::Value::String(fb.clone());
                    } else {
                        stale_tags.push(tag.clone());
                    }
                } else {
                    stale_tags.push(tag.clone());
                }
            }
        }
        for tag in stale_tags {
            tags.remove(&tag);
        }
    }

    let serialized = serde_json::to_vec(&json)
        .map_err(|_| ProxyError::Upstream("failed serializing filtered npm packument".into()))?;

    Ok(ProxyResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serialized,
    })
}

/// Handle `/registry/pypi/simple/<pkg>/` (PEP 503 Simple Repository API).
async fn handle_pypi_registry(
    state: &HandlerState,
    subpath: &str,
) -> Result<ProxyResponse, ProxyError> {
    let config = state.egress_policy.config();
    let trimmed = subpath.trim_matches('/');

    let Some(pkg_part) = trimmed.strip_prefix("simple/") else {
        return Err(ProxyError::InvalidPath {
            reason: format!("unsupported PyPI registry firewall path: /registry/pypi/{subpath}"),
        });
    };
    let pkg_name = pkg_part.trim_matches('/');
    if !is_valid_pypi_name(pkg_name) {
        return Err(ProxyError::InvalidPath {
            reason: format!("invalid PyPI package name: {pkg_name}"),
        });
    }

    if requires_approval_or_denial(config.packages.action_on_typosquat) {
        if let Some(target) = detect_likely_typosquat(pkg_name, &Registry::PyPI) {
            return Ok(forbidden_response(&format!(
                "PyPI package '{pkg_name}' is a suspected typosquat of popular package '{target}'"
            )));
        }
    }

    let private_reg = resolve_private_registry(
        pkg_name,
        &Registry::PyPI,
        &config.packages.private_registries,
    );
    let upstream_base = private_reg
        .map(|r| r.url.trim_end_matches('/'))
        .or_else(|| {
            state
                .registry_override
                .as_ref()
                .and_then(|o| o.pypi_base_url.as_deref())
                .map(|u| u.trim_end_matches('/'))
        })
        .unwrap_or("https://pypi.org");
    let upstream_url = format!("{upstream_base}/pypi/{pkg_name}/json");

    let resp = state
        .client
        .get(&upstream_url)
        .send()
        .await
        .map_err(|e| ProxyError::Upstream(format!("PyPI metadata fetch failed: {e}")))?;
    let status = resp.status().as_u16();
    let body = read_bounded(resp, METADATA_LIMIT).await?;
    if status != 200 {
        return Ok(ProxyResponse {
            status,
            headers: vec![],
            body,
        });
    }
    let json: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| ProxyError::Upstream("invalid PyPI JSON".into()))?;
    let releases = json["releases"]
        .as_object()
        .ok_or_else(|| ProxyError::Upstream("PyPI metadata lacks releases".into()))?;
    let versions: Vec<_> = releases.keys().map(String::as_str).collect();
    let advisories =
        fetch_osv_advisories(state, "PyPI", pkg_name, &versions, private_reg.is_some()).await?;
    Ok(build_filtered_pypi_simple_index(
        pkg_name,
        &json,
        &advisories,
        config,
        OffsetDateTime::now_utc(),
    ))
}

/// Filter `PyPI` releases and render a PEP 503 Simple HTML index containing only safe artifacts.
#[allow(clippy::too_many_lines)]
pub(crate) fn build_filtered_pypi_simple_index(
    pkg_name: &str,
    json: &serde_json::Value,
    advisories: &VersionAdvisories,
    config: &SanctumConfig,
    now: OffsetDateTime,
) -> ProxyResponse {
    let require_binary_only = config.sentinel.pip.require_binary_only;
    let mut links = Vec::new();
    let mut blocked_reasons = Vec::new();

    if let Some(releases) = json.get("releases").and_then(serde_json::Value::as_object) {
        for (ver, files_val) in releases {
            let Some(files) = files_val.as_array() else {
                continue;
            };
            for file in files {
                let yanked = file
                    .get("yanked")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if yanked {
                    continue;
                }
                let packagetype = file
                    .get("packagetype")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if require_binary_only && packagetype != "bdist_wheel" {
                    continue;
                }

                let published_at = file
                    .get("upload_time_iso_8601")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| {
                        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                            .ok()
                    });
                if published_at.is_none()
                    && config.packages.min_age_hours > 0
                    && requires_approval_or_denial(config.packages.action_on_new_package)
                {
                    if blocked_reasons.is_empty() {
                        blocked_reasons.push("missing file publication date".to_owned());
                    }
                    continue;
                }
                let mut meta = ArtifactMetadata {
                    exists: true,
                    resolved_version: Some(ver.clone()),
                    published_at,
                    is_yanked_or_deprecated: false,
                    deprecation_reason: None,
                    has_install_scripts: packagetype == "sdist",
                    integrity_digest: file
                        .get("digests")
                        .and_then(|d| d.get("sha256"))
                        .and_then(serde_json::Value::as_str)
                        .map(|h| format!("sha256:{h}")),
                    ..Default::default()
                };
                attach_advisories(&mut meta, ver, advisories);
                let spec = PackageSpec {
                    ecosystem: Registry::PyPI,
                    name: pkg_name.to_owned(),
                    version: Some(ver.clone()),
                    is_transitive: true,
                };
                let verdict =
                    evaluate_artifact_safety(&spec, &meta, &config.packages, Some(config), now);
                if let Some(block) = verdict.blocks.first().or_else(|| verdict.asks.first()) {
                    if blocked_reasons.len() < 3 {
                        blocked_reasons.push(block.message.clone());
                    }
                    continue;
                }

                let Some(url) = file.get("url").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let Some(filename) = file.get("filename").and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let private = resolve_private_registry(
                    pkg_name,
                    &Registry::PyPI,
                    &config.packages.private_registries,
                );
                let valid_origin = reqwest::Url::parse(url).is_ok_and(|u| {
                    u.username().is_empty()
                        && u.password().is_none()
                        && u.fragment().is_none()
                        && private.map_or_else(
                            || {
                                u.scheme() == "https"
                                    && u.host_str() == Some("files.pythonhosted.org")
                                    && u.port().is_none()
                            },
                            |r| {
                                reqwest::Url::parse(&r.url)
                                    .is_ok_and(|base| base.origin() == u.origin())
                            },
                        )
                });
                let Some(sha256) = file["digests"]["sha256"]
                    .as_str()
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                else {
                    if blocked_reasons.is_empty() {
                        blocked_reasons.push("missing valid SHA-256 digest".to_owned());
                    }
                    continue;
                };
                if !valid_origin {
                    if blocked_reasons.is_empty() {
                        blocked_reasons.push("untrusted Python distribution origin".to_owned());
                    }
                    continue;
                }
                let href = format!("{url}#sha256={sha256}");
                let escaped_href = html_escape(&href);
                let escaped_name = html_escape(filename);
                let requires_python = file["requires_python"]
                    .as_str()
                    .map_or_else(String::new, |value| {
                        format!(" data-requires-python=\"{}\"", html_escape(value))
                    });
                links.push(format!(
                    "    <a href=\"{escaped_href}\"{requires_python}>{escaped_name}</a><br/>"
                ));
            }
        }
    }

    if links.is_empty() && !blocked_reasons.is_empty() {
        return forbidden_response(&blocked_reasons.join("; "));
    }

    let safe_pkg = html_escape(pkg_name);
    let html = format!(
        "<!DOCTYPE html>\n<html><head><title>Links for {safe_pkg}</title></head>\n<body>\n<h1>Links for {safe_pkg}</h1>\n{}\n</body></html>\n",
        links.join("\n")
    );

    ProxyResponse {
        status: 200,
        headers: vec![(
            "content-type".to_owned(),
            "text/html; charset=utf-8".to_owned(),
        )],
        body: html.into_bytes(),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sanctum_types::config::PolicyAction;

    #[test]
    fn npm_integrity_checks_the_strongest_available_digest() {
        let digest = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"abc"));
        assert!(matches_integrity(b"abc", &format!("sha256-{digest}")));
        assert!(!matches_integrity(
            b"abc",
            &format!("sha256-{digest} sha512-wrong")
        ));
        assert!(!matches_integrity(b"abcd", &format!("sha256-{digest}")));
    }

    #[test]
    fn advisories_and_approvals_affect_only_the_selected_npm_release() {
        let registry_doc = serde_json::json!({"dist-tags":{"latest":"20.0.0"}, "versions":{
            "20.0.0":{"version":"20.0.0"}, "10.0.0":{"version":"10.0.0"}, "2.0.0":{"version":"2.0.0"}
        }});
        let advisories = HashMap::from([("20.0.0".into(), Err(AdvisoryError::Timeout))]);
        let cfg = SanctumConfig::default(); // default availability policy asks for approval
        let result = filter_and_rewrite_npm_packument(
            "demo",
            registry_doc,
            &advisories,
            &cfg,
            9847,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&result.body).unwrap();
        assert!(doc["versions"].get("20.0.0").is_none());
        assert_eq!(doc["dist-tags"]["latest"], "10.0.0");
    }

    #[test]
    fn npm_packument_strips_too_new_versions_and_rewrites_tarballs() {
        let packument = r#"{
            "name": "demo-lib",
            "dist-tags": { "latest": "2.0.0" },
            "time": {
                "1.0.0": "2025-01-01T00:00:00Z",
                "2.0.0": "2026-12-09T10:30:00Z"
            },
            "versions": {
                "1.0.0": {
                    "version": "1.0.0",
                    "dist": {
                        "integrity": "sha512-old",
                        "tarball": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz"
                    }
                },
                "2.0.0": {
                    "version": "2.0.0",
                    "dist": {
                        "integrity": "sha512-new",
                        "tarball": "https://registry.npmjs.org/demo-lib/-/demo-lib-2.0.0.tgz"
                    }
                }
            }
        }"#;

        let mut cfg = SanctumConfig::default();
        cfg.packages.min_age_hours = 48;
        cfg.packages.action_on_new_package = PolicyAction::Block;

        let now = OffsetDateTime::parse(
            "2026-12-09T12:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();

        let resp = filter_and_rewrite_npm_packument(
            "demo-lib",
            serde_json::from_str(packument).unwrap(),
            &HashMap::new(),
            &cfg,
            9847,
            now,
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        let out: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        // 2.0.0 (1.5h old) MUST be stripped; 1.0.0 survives and dist-tags.latest falls back to 1.0.0!
        assert!(out["versions"].get("2.0.0").is_none());
        assert!(out["versions"].get("1.0.0").is_some());
        assert_eq!(out["dist-tags"]["latest"].as_str(), Some("1.0.0"));
        assert_eq!(
            out["versions"]["1.0.0"]["dist"]["tarball"].as_str(),
            Some("http://127.0.0.1:9847/registry/npm/demo-lib/-/demo-lib-1.0.0.tgz")
        );
    }

    #[test]
    fn npm_packument_blocks_malicious_advisory_with_403() {
        let packument = r#"{"name":"evil","versions":{"1.0.0":{"version":"1.0.0"}}}"#;
        let mal = vec![AdvisoryFinding {
            id: "MAL-2026-7777".to_owned(),
            summary: "Exfiltrates env vars".to_owned(),
            is_malicious: true,
        }];
        let resp = filter_and_rewrite_npm_packument(
            "evil",
            serde_json::from_str(packument).unwrap(),
            &HashMap::from([("1.0.0".into(), Ok(mal))]),
            &SanctumConfig::default(),
            9847,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        assert_eq!(resp.status, 403);
        let text = String::from_utf8(resp.body).unwrap();
        assert!(text.contains("MAL-2026-7777"));
    }

    #[test]
    fn pypi_simple_index_filters_sdist_yanked_and_too_new_and_blocks_malware() {
        let pypi_json = r#"{
            "info": { "name": "demo" },
            "releases": {
                "1.0.0": [
                    {
                        "filename": "demo-1.0.0-py3-none-any.whl",
                        "packagetype": "bdist_wheel",
                        "upload_time_iso_8601": "2025-01-01T00:00:00Z",
                        "yanked": false,
                        "url": "https://files.pythonhosted.org/packages/demo-1.0.0-py3-none-any.whl",
                        "digests": { "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
                    },
                    {
                        "filename": "demo-1.0.0.tar.gz",
                        "packagetype": "sdist",
                        "upload_time_iso_8601": "2025-01-01T00:00:00Z",
                        "yanked": false,
                        "url": "https://files.pythonhosted.org/packages/demo-1.0.0.tar.gz",
                        "digests": { "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
                    }
                ],
                "2.0.0": [
                    {
                        "filename": "demo-2.0.0-py3-none-any.whl",
                        "packagetype": "bdist_wheel",
                        "upload_time_iso_8601": "2026-12-09T11:30:00Z",
                        "yanked": false,
                        "url": "https://files.pythonhosted.org/packages/demo-2.0.0-py3-none-any.whl",
                        "digests": { "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" }
                    }
                ]
            }
        }"#;

        let mut cfg = SanctumConfig::default();
        cfg.packages.min_age_hours = 48;
        cfg.packages.action_on_new_package = PolicyAction::Block;
        cfg.sentinel.pip.require_binary_only = true;
        let now = OffsetDateTime::parse(
            "2026-12-09T12:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();

        let resp = build_filtered_pypi_simple_index(
            "demo",
            &serde_json::from_str(pypi_json).unwrap(),
            &HashMap::new(),
            &cfg,
            now,
        );
        assert_eq!(resp.status, 200);
        let html = String::from_utf8(resp.body).unwrap();
        assert!(html.contains("demo-1.0.0-py3-none-any.whl#sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(
            !html.contains("demo-1.0.0.tar.gz"),
            "sdist must be stripped when require_binary_only=true"
        );
        assert!(
            !html.contains("demo-2.0.0"),
            "too-new 2.0.0 must be stripped"
        );

        let mal = vec![AdvisoryFinding {
            id: "MAL-2026-8888".to_owned(),
            summary: "Malicious setup.py".to_owned(),
            is_malicious: true,
        }];
        let blocked = build_filtered_pypi_simple_index(
            "demo",
            &serde_json::from_str(pypi_json).unwrap(),
            &HashMap::from([("1.0.0".into(), Ok(mal))]),
            &cfg,
            now,
        );
        assert_eq!(blocked.status, 403);
    }
}

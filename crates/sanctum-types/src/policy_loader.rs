//! Unified configuration loader, layered merger, and monotonic security-floor engine.
//!
//! This module is the **single source of truth** used by `sanctum-daemon`,
//! `sanctum-cli`, `sanctum hook`, `sanctum-proxy`, and `sanctum scan`.
//!
//! # Layer hierarchy (lowest to highest priority, with strict security floor)
//!
//! 1. Built-in defaults + `profile` posture (`audit` | `balanced` | `strict` | `paranoid`)
//! 2. Optional org / managed floor (`/etc/sanctum/policy.toml` on Unix, `%ProgramData%\sanctum\policy.toml` on Windows)
//! 3. User global config (`WellKnownPaths::global_config_path()` — `~/.sanctum/config.toml` if present, else platform config dir)
//! 4. Trusted per-repo override from user global `[repos."<canonical_cwd>"]`
//! 5. Untrusted project-local `.sanctum/config.toml` — **strictly monotonic tightening only**
//!    on every single security control. A hostile repository can NEVER weaken global protections,
//!    inject allowlists, lower budgets, bypass CEL/MCP rules, or disable package/proxy enforcement.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::config::{BudgetAmount, CelRuleAction, PolicyAction, PthResponse, SanctumConfig};
use crate::paths::{WellKnownPaths, CONFIG_FILE_NAME, DOT_CONFIG_DIR_NAME};

/// Maximum config file size (1 MB).
pub const MAX_CONFIG_SIZE: u64 = 1_048_576;

/// Provenance record describing a config layer that contributed to the resolved policy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ConfigLayer {
    /// Layer kind (`"managed"`, `"global"`, `"trusted_repo_override"`, `"project_local"`).
    pub kind: &'static str,
    /// Filesystem path loaded (or repo key for trusted overrides).
    pub source: String,
}

impl std::fmt::Display for ConfigLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.source)
    }
}

/// Result of resolving Sanctum's effective configuration across all layers.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    /// Effective merged configuration with all security floors enforced.
    pub config: SanctumConfig,
    /// Ordered list of layers loaded.
    pub layers: Vec<ConfigLayer>,
    /// Human-readable audit trail of every security-floor clamp applied to untrusted local config.
    pub floor_clamps: Vec<String>,
    /// Semantic validation warnings/errors discovered during resolution.
    pub diagnostics: Vec<String>,
}

/// Load and strictly parse a single TOML config file (rejecting unknown fields and >1 MB files).
///
/// # Errors
///
/// Returns an error string if the file cannot be read, exceeds [`MAX_CONFIG_SIZE`],
/// is a symlink to an unreadable target, or fails strict TOML parsing.
pub fn load_config_file(path: &Path) -> Result<SanctumConfig, String> {
    if optional_layer(path)?.is_none() {
        return Ok(SanctumConfig::default());
    }
    read_config_file(path)
}

fn optional_layer(path: &Path) -> Result<Option<&Path>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to inspect config {}: {e}", path.display())),
    }
}

fn read_config_file(path: &Path) -> Result<SanctumConfig, String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
    }
    let file = options
        .open(path)
        .map_err(|e| format!("failed to open config {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat config {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("config {} must be a regular file", path.display()));
    }
    let mut content = String::new();
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_string(&mut content)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    if content.len() as u64 > MAX_CONFIG_SIZE {
        return Err(format!(
            "config file {} too large (max {MAX_CONFIG_SIZE} bytes)",
            path.display()
        ));
    }
    let mut cfg: SanctumConfig = toml::from_str(&content)
        .map_err(|e| format!("failed to parse config {}: {e}", path.display()))?;
    cfg.apply_profile_posture();
    let errors = cfg.validate_semantics();
    if !errors.is_empty() {
        return Err(format!(
            "invalid config {}: {}",
            path.display(),
            errors.join("; ")
        ));
    }
    Ok(cfg)
}

/// Platform-standard managed/organization policy path (optional).
#[must_use]
pub fn managed_policy_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/etc/sanctum/policy.toml")
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        base.join("sanctum").join("policy.toml")
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("/etc/sanctum/policy.toml")
    }
}

/// Resolve the effective [`SanctumConfig`] for the current working directory.
///
/// # Errors
///
/// Returns an error if an existing global, managed, or project-local config file
/// is unreadable or contains invalid TOML (fail-closed — callers must NOT silently
/// drop to permissive defaults on parse errors!).
pub fn load_effective_config() -> Result<ResolvedConfig, String> {
    let paths = WellKnownPaths::require()?;
    let global_path = paths.global_config_path();
    let managed = managed_policy_path();
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot determine policy directory: {e}"))?;
    let global = optional_layer(&global_path)?;
    let mut resolved =
        load_effective_config_from(optional_layer(&managed)?, global, None, Some(&cwd))?;
    let home = paths.ssh_dir.parent();
    let temp_dir = std::env::temp_dir().canonicalize().ok();
    let mut directories = Vec::new();
    for dir in cwd.ancestors() {
        if Some(dir) == home || Some(dir) == temp_dir.as_deref() || dir.parent().is_none() {
            break;
        }
        directories.push(dir);
    }
    // Inside a checkout, walk from the outer checkout root to the invocation directory.
    // Include enclosing checkout policy for nested repositories and submodules.
    if let Some(last) = directories
        .iter()
        .rposition(|dir| dir.join(".git").exists())
    {
        directories.truncate(last + 1);
    }
    for dir in directories.into_iter().rev() {
        let local = dir.join(DOT_CONFIG_DIR_NAME).join(CONFIG_FILE_NAME);
        if optional_layer(&local)?.is_some() {
            merge_local_file(&mut resolved, &local, global)?;
        }
    }
    Ok(resolved)
}

/// Deterministic, testable layered resolver accepting explicit file paths.
///
/// # Errors
///
/// Returns an error if any provided config file fails to read or parse.
pub fn load_effective_config_from(
    managed_path: Option<&Path>,
    global_path: Option<&Path>,
    local_path: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<ResolvedConfig, String> {
    let mut layers = Vec::new();
    let mut floor_clamps = Vec::new();

    // 1. Load user global config (or defaults).
    let mut effective = if let Some(gp) = global_path {
        let cfg = read_config_file(gp)?;
        layers.push(ConfigLayer {
            kind: "global",
            source: gp.display().to_string(),
        });
        cfg
    } else {
        SanctumConfig::default()
    };

    // 2. Apply trusted per-repo overrides defined inside the user's global config.
    if let Some(dir) = cwd {
        let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if let Some((repo_path, repo_override)) = canonical.ancestors().find_map(|path| {
            let raw = path.to_str()?;
            let policy = effective.repos.get(raw);
            #[cfg(windows)]
            let policy = policy.or_else(|| {
                // canonicalize() returns verbatim drive or UNC paths. Match the
                // ordinary absolute spelling used in a workstation's config.
                let rest = raw.strip_prefix(r"\\?\")?;
                let unc;
                let ordinary = if let Some(share) = rest.strip_prefix(r"UNC\") {
                    unc = format!(r"\\{share}");
                    unc.as_str()
                } else {
                    rest
                };
                effective.repos.iter().find_map(|(key, policy)| {
                    (Path::new(key) == Path::new(ordinary)).then_some(policy)
                })
            });
            policy.cloned().map(|policy| (path, policy))
        }) {
            layers.push(ConfigLayer {
                kind: "trusted_repo_override",
                source: repo_path.display().to_string(),
            });
            if let Some(profile) = repo_override.profile {
                effective.profile = profile;
                effective.apply_profile_posture();
            }
            for tool in repo_override.mcp_allow_tools {
                let server = effective.mcp.servers.entry("*".to_owned()).or_default();
                if !server.allow_tools.contains(&tool) {
                    server.allow_tools.push(tool);
                }
            }
            for pkg in repo_override.package_allowlist {
                if !effective.sentinel.npm.allowlist.contains(&pkg) {
                    effective.sentinel.npm.allowlist.push(pkg.clone());
                }
                if !effective.sentinel.pip.allowlist.contains(&pkg) {
                    effective.sentinel.pip.allowlist.push(pkg.clone());
                }
                if !effective.sentinel.cargo.allowlist.contains(&pkg) {
                    effective.sentinel.cargo.allowlist.push(pkg.clone());
                }
                if !effective.sentinel.go.allowlist.contains(&pkg) {
                    effective.sentinel.go.allowlist.push(pkg.clone());
                }
                if !effective.sentinel.homebrew.allowlist.contains(&pkg) {
                    effective.sentinel.homebrew.allowlist.push(pkg);
                }
            }
            for excl in repo_override.sensitive_read_exclude {
                if !effective.paths.sensitive_read.exclude.contains(&excl) {
                    effective.paths.sensitive_read.exclude.push(excl);
                }
            }
        }
    }

    // 3. If managed/org policy exists, enforce it as an immutable floor OVER global config.
    if let Some(mp) = managed_path {
        let managed = read_config_file(mp)?;
        layers.insert(
            0,
            ConfigLayer {
                kind: "managed",
                source: mp.display().to_string(),
            },
        );
        let clamps = enforce_monotonic_floor(&mut effective, &managed, "managed policy floor");
        floor_clamps.extend(clamps);
    }

    let mut resolved = ResolvedConfig {
        config: effective,
        layers,
        floor_clamps,
        diagnostics: Vec::new(),
    };
    validate_effective(&resolved.config)?;
    if let Some(lp) = local_path {
        merge_local_file(&mut resolved, lp, global_path)?;
    }
    Ok(resolved)
}

fn merge_local_file(
    resolved: &mut ResolvedConfig,
    local: &Path,
    global: Option<&Path>,
) -> Result<(), String> {
    if global.is_some_and(|gp| paths_refer_to_same_file(gp, local)) {
        return Ok(());
    }
    let layer = read_config_file(local)?;
    resolved.layers.push(ConfigLayer {
        kind: "project_local",
        source: local.display().to_string(),
    });
    resolved
        .floor_clamps
        .extend(merge_untrusted_local(&mut resolved.config, &layer));
    validate_effective(&resolved.config)
}

fn validate_effective(config: &SanctumConfig) -> Result<(), String> {
    let errors = config.validate_semantics();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("invalid effective policy: {}", errors.join("; ")))
    }
}

/// Check if two paths refer to the same underlying file (preventing `$HOME/.sanctum/config.toml`
/// from being misclassified as an untrusted project-local config when running from `$HOME`).
#[must_use]
pub fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Merge an untrusted project-local config into `effective` (which holds the global/managed
/// baseline), guaranteeing **strict monotonic tightening** on every security control.
///
/// Returns human-readable messages describing every attempted weakening that was clamped.
#[allow(clippy::too_many_lines)]
pub fn merge_untrusted_local(effective: &mut SanctumConfig, local: &SanctumConfig) -> Vec<String> {
    let mut clamps = Vec::new();
    let global = effective.clone();

    // Start from local values for tightening candidates, then enforce the global floor across ALL fields.
    // Profile: local can only tighten posture (Audit < Balanced < Strict < Paranoid).
    if local.profile > effective.profile {
        effective.profile = local.profile;
        effective.apply_profile_posture();
    } else if local.profile < effective.profile {
        clamps.push(format!(
            "project-local config cannot relax profile from {:?} to {:?}",
            effective.profile, local.profile
        ));
    }

    // Fail-mode: every boundary takes the stricter action.
    effective.fail_mode.on_config_error = effective
        .fail_mode
        .on_config_error
        .strictest(local.fail_mode.on_config_error);
    effective.fail_mode.on_parse_error = effective
        .fail_mode
        .on_parse_error
        .strictest(local.fail_mode.on_parse_error);
    effective.fail_mode.on_registry_timeout = effective
        .fail_mode
        .on_registry_timeout
        .strictest(local.fail_mode.on_registry_timeout);
    effective.fail_mode.on_registry_error = effective
        .fail_mode
        .on_registry_error
        .strictest(local.fail_mode.on_registry_error);
    effective.fail_mode.on_daemon_unavailable = effective
        .fail_mode
        .on_daemon_unavailable
        .strictest(local.fail_mode.on_daemon_unavailable);
    effective.fail_mode.on_sandbox_unavailable = effective
        .fail_mode
        .on_sandbox_unavailable
        .strictest(local.fail_mode.on_sandbox_unavailable);
    effective.fail_mode.on_oversized_file = effective
        .fail_mode
        .on_oversized_file
        .strictest(local.fail_mode.on_oversized_file);
    effective.fail_mode.on_cel_error = effective
        .fail_mode
        .on_cel_error
        .strictest(local.fail_mode.on_cel_error);

    // Sentinel core booleans (OR = can only turn ON, never OFF).
    effective.sentinel.watch_pth |= local.sentinel.watch_pth;
    effective.sentinel.watch_credentials |= local.sentinel.watch_credentials;
    effective.sentinel.watch_network |= local.sentinel.watch_network;
    effective.sentinel.watch_npm |= local.sentinel.watch_npm;

    // pth_response: Quarantine > Alert > Log.
    effective.sentinel.pth_response =
        match (effective.sentinel.pth_response, local.sentinel.pth_response) {
            (PthResponse::Quarantine, _) | (_, PthResponse::Quarantine) => PthResponse::Quarantine,
            (PthResponse::Alert, _) | (_, PthResponse::Alert) => PthResponse::Alert,
            _ => PthResponse::Log,
        };

    // Untrusted local config can NEVER expand pth_allowlist or credential_allowlist.
    if local
        .sentinel
        .credential_allowlist
        .iter()
        .any(|e| !global.sentinel.credential_allowlist.contains(e))
    {
        clamps.push(
            "project-local config cannot add entries to sentinel.credential_allowlist".to_owned(),
        );
    }
    if local
        .sentinel
        .pth_allowlist
        .iter()
        .any(|e| !global.sentinel.pth_allowlist.contains(e))
    {
        clamps.push("project-local config cannot add entries to sentinel.pth_allowlist".to_owned());
    }

    // Network: local can only add to destination_blocklist and lower thresholds (stricter).
    for ip in &local.sentinel.network.destination_blocklist {
        if !effective
            .sentinel
            .network
            .destination_blocklist
            .contains(ip)
        {
            effective
                .sentinel
                .network
                .destination_blocklist
                .push(ip.clone());
        }
    }
    effective.sentinel.network.exfiltration_warn_bytes = effective
        .sentinel
        .network
        .exfiltration_warn_bytes
        .min(local.sentinel.network.exfiltration_warn_bytes);
    effective.sentinel.network.exfiltration_block_bytes = effective
        .sentinel
        .network
        .exfiltration_block_bytes
        .min(local.sentinel.network.exfiltration_block_bytes);
    // Do NOT allow local to expand process_allowlist, destination_allowlist, safe_ports, or exfiltration_host_allowlist!

    // Ecosystem protections: booleans strictly OR (can only tighten), allowlists/trusted_* NEVER expanded by untrusted repo!
    effective.sentinel.npm.watch_lifecycle |= local.sentinel.npm.watch_lifecycle;
    effective.sentinel.npm.ignore_scripts_warning |= local.sentinel.npm.ignore_scripts_warning;
    effective.sentinel.npm.ignore_scripts_required |= local.sentinel.npm.ignore_scripts_required;
    for dir in &local.sentinel.npm.project_dirs {
        if !effective.sentinel.npm.project_dirs.contains(dir) {
            effective.sentinel.npm.project_dirs.push(dir.clone());
        }
    }
    effective.sentinel.cargo.warn_build_scripts |= local.sentinel.cargo.warn_build_scripts;
    effective.sentinel.pip.warn_source_installs |= local.sentinel.pip.warn_source_installs;
    effective.sentinel.pip.require_binary_only |= local.sentinel.pip.require_binary_only;
    effective.sentinel.homebrew.warn_untrusted_taps |= local.sentinel.homebrew.warn_untrusted_taps;
    effective.sentinel.homebrew.warn_no_quarantine |= local.sentinel.homebrew.warn_no_quarantine;
    effective.sentinel.homebrew.block_external_formula_installs |=
        local.sentinel.homebrew.block_external_formula_installs;
    effective.sentinel.homebrew.warn_brewfile |= local.sentinel.homebrew.warn_brewfile;
    effective.sentinel.nuget.warn_implicit_restore |= local.sentinel.nuget.warn_implicit_restore;
    effective.sentinel.maven.warn_wrapper_download |= local.sentinel.maven.warn_wrapper_download;
    effective.sentinel.gradle.warn_dynamic_versions |= local.sentinel.gradle.warn_dynamic_versions;

    // AI Firewall core protections.
    effective.ai_firewall.claude_hooks |= local.ai_firewall.claude_hooks;
    effective.ai_firewall.redact_credentials |= local.ai_firewall.redact_credentials;
    effective.ai_firewall.mcp_audit |= local.ai_firewall.mcp_audit;
    effective.ai_firewall.check_package_existence |= local.ai_firewall.check_package_existence;
    // Never allow local config to starve package_check_timeout_ms below global (prevents timeout-induced fail-open).
    if local.ai_firewall.package_check_timeout_ms < effective.ai_firewall.package_check_timeout_ms {
        clamps.push(
            "project-local config cannot lower package_check_timeout_ms below global".to_owned(),
        );
    }

    // default_mcp_policy: Allow < Warn < Ask < Deny (monotonic!).
    if local.ai_firewall.default_mcp_policy > effective.ai_firewall.default_mcp_policy {
        effective.ai_firewall.default_mcp_policy = local.ai_firewall.default_mcp_policy;
    } else if local.ai_firewall.default_mcp_policy < effective.ai_firewall.default_mcp_policy {
        clamps.push(format!(
            "project-local config cannot weaken default_mcp_policy from {:?} to {:?}",
            effective.ai_firewall.default_mcp_policy, local.ai_firewall.default_mcp_policy
        ));
    }

    // MCP rules: local may ONLY add path restrictions (non-empty restricted_paths), NEVER empty-path allow rules!
    let restrictions = &mut effective.ai_firewall.mcp_restrictions;
    for rule in local
        .ai_firewall
        .mcp_rules
        .iter()
        .chain(&local.ai_firewall.mcp_restrictions.rules)
    {
        if rule.restricted_paths.is_empty() {
            clamps.push(format!(
                "project-local config cannot add unrestricted MCP allow rule for '{}'",
                rule.tool
            ));
            continue;
        }
        if !restrictions.rules.contains(rule) {
            restrictions.rules.push(rule.clone());
        }
    }

    // MCP CEL rules: local may ONLY add Deny/Warn/Ask rules, NEVER Allow rules!
    for cel_rule in local
        .ai_firewall
        .mcp_cel_rules
        .iter()
        .chain(&local.ai_firewall.mcp_restrictions.cel_rules)
    {
        if cel_rule.action == CelRuleAction::Allow {
            clamps.push("project-local config cannot add MCP CEL allow rule".to_owned());
            continue;
        }
        if !restrictions.cel_rules.contains(cel_rule) {
            restrictions.cel_rules.push(cel_rule.clone());
        }
    }

    // Entropy: finite, clamped, and strictly <= global (lower threshold/length = MORE sensitive = stricter).
    if local.ai_firewall.entropy_threshold.is_finite() {
        let local_clamped = local.ai_firewall.entropy_threshold.clamp(3.5, 6.5);
        if local_clamped < effective.ai_firewall.entropy_threshold {
            effective.ai_firewall.entropy_threshold = local_clamped;
        } else if local_clamped > effective.ai_firewall.entropy_threshold {
            clamps.push(format!(
                "project-local config cannot raise entropy_threshold above global ({})",
                effective.ai_firewall.entropy_threshold
            ));
        }
    } else {
        clamps.push("project-local config had non-finite entropy_threshold — rejected".to_owned());
    }
    let local_min_len = local.ai_firewall.entropy_min_length.clamp(16, 128);
    if local_min_len < effective.ai_firewall.entropy_min_length {
        effective.ai_firewall.entropy_min_length = local_min_len;
    } else if local_min_len > effective.ai_firewall.entropy_min_length {
        clamps.push(format!(
            "project-local config cannot raise entropy_min_length above global ({})",
            effective.ai_firewall.entropy_min_length
        ));
    }

    // Docker: booleans strictly OR; local cannot add trusted_registries.
    effective.ai_firewall.docker.warn_latest |= local.ai_firewall.docker.warn_latest;
    effective.ai_firewall.docker.warn_remote_add |= local.ai_firewall.docker.warn_remote_add;
    effective.ai_firewall.docker.warn_pipe_install |= local.ai_firewall.docker.warn_pipe_install;

    // Secrets v2: strictest action, additive custom patterns only.
    effective.secrets.action_on_write = effective
        .secrets
        .action_on_write
        .strictest(local.secrets.action_on_write);
    effective.secrets.action_on_bash = effective
        .secrets
        .action_on_bash
        .strictest(local.secrets.action_on_bash);
    effective.secrets.action_on_mcp_args = effective
        .secrets
        .action_on_mcp_args
        .strictest(local.secrets.action_on_mcp_args);
    effective.secrets.action_on_proxy_egress = effective
        .secrets
        .action_on_proxy_egress
        .strictest(local.secrets.action_on_proxy_egress);
    effective.secrets.homoglyph_action = effective
        .secrets
        .homoglyph_action
        .strictest(local.secrets.homoglyph_action);
    for pat in &local.secrets.custom_patterns {
        if pat.action != PolicyAction::Allow
            && !effective
                .secrets
                .custom_patterns
                .iter()
                .any(|p| p.id == pat.id)
        {
            effective.secrets.custom_patterns.push(pat.clone());
        }
    }

    // Paths v2: local can ONLY add sensitive/protected entries, NEVER exclude!
    for p in &local.paths.sensitive_read.add {
        if !effective.paths.sensitive_read.add.contains(p) {
            effective.paths.sensitive_read.add.push(p.clone());
        }
    }
    if !local.paths.sensitive_read.exclude.is_empty() {
        clamps.push("project-local config cannot add paths.sensitive_read.exclude".to_owned());
    }
    for p in &local.paths.protected_write.add {
        if !effective.paths.protected_write.add.contains(p) {
            effective.paths.protected_write.add.push(p.clone());
        }
    }
    if !local.paths.protected_write.exclude.is_empty() {
        clamps.push("project-local config cannot add paths.protected_write.exclude".to_owned());
    }
    for v in &local.paths.sensitive_env_vars.add {
        if !effective.paths.sensitive_env_vars.add.contains(v) {
            effective.paths.sensitive_env_vars.add.push(v.clone());
        }
    }

    // Packages v2: strictly tighten age gate and actions; local cannot add private_registries.
    effective.packages.min_age_hours = effective
        .packages
        .min_age_hours
        .max(local.packages.min_age_hours);
    effective.packages.action_on_new_package = effective
        .packages
        .action_on_new_package
        .strictest(local.packages.action_on_new_package);
    effective.packages.action_on_missing_package = effective
        .packages
        .action_on_missing_package
        .strictest(local.packages.action_on_missing_package);
    effective.packages.action_on_install_scripts = effective
        .packages
        .action_on_install_scripts
        .strictest(local.packages.action_on_install_scripts);
    effective.packages.action_on_typosquat = effective
        .packages
        .action_on_typosquat
        .strictest(local.packages.action_on_typosquat);
    effective.packages.action_on_malicious = effective
        .packages
        .action_on_malicious
        .strictest(local.packages.action_on_malicious);
    effective.packages.action_on_vulnerability = effective
        .packages
        .action_on_vulnerability
        .strictest(local.packages.action_on_vulnerability);
    if local.packages.registry_proxy && !effective.packages.registry_proxy {
        clamps.push(
            "enable packages.registry_proxy in a trusted policy to route package-manager traffic"
                .to_owned(),
        );
    }
    if !local.packages.private_registries.is_empty() {
        clamps.push("project-local config cannot add packages.private_registries".to_owned());
    }

    // MCP v2: strictly tighten; local can only add deny_tools and restricted_paths on servers.
    effective.mcp.pin_schemas |= local.mcp.pin_schemas;
    effective.mcp.scan_arguments_for_secrets |= local.mcp.scan_arguments_for_secrets;
    effective.mcp.scan_outputs_for_injection = effective
        .mcp
        .scan_outputs_for_injection
        .strictest(local.mcp.scan_outputs_for_injection);
    for (srv, local_srv) in &local.mcp.servers {
        if !local_srv.allow_tools.is_empty() || !local_srv.skip_path_keys.is_empty() {
            clamps.push(format!(
                "project-local config cannot add allow_tools/skip_path_keys for MCP server '{srv}'"
            ));
        }
        let entry = effective.mcp.servers.entry(srv.clone()).or_default();
        for dt in &local_srv.deny_tools {
            if !entry.deny_tools.contains(dt) {
                entry.deny_tools.push(dt.clone());
            }
        }
        for rp in &local_srv.restricted_paths {
            if !entry.restricted_paths.contains(rp) {
                entry.restricted_paths.push(rp.clone());
            }
        }
    }

    // Unified rules: local can ONLY add non-Allow rules.
    for rule in &local.rules {
        if rule.action == PolicyAction::Allow {
            clamps.push(format!(
                "project-local config cannot add Allow rule '{}'",
                rule.id
            ));
            continue;
        }
        if !effective.rules.iter().any(|r| r.id == rule.id) {
            effective.rules.push(rule.clone());
        }
    }

    // Untrusted local config can NEVER add exceptions or trusted repo overrides!
    if !local.exceptions.is_empty() {
        clamps.push("project-local config cannot define [[exceptions]]".to_owned());
    }
    if !local.repos.is_empty() {
        clamps.push("project-local config cannot define [repos] overrides".to_owned());
    }

    // Sandbox: local can only tighten fail_closed.
    effective.sandbox.fail_closed |= local.sandbox.fail_closed;

    // Budgets: local can ONLY lower (tighten) caps, never raise or wipe them.
    effective.budgets.default_session = tighter_budget(
        effective.budgets.default_session.as_ref(),
        local.budgets.default_session.as_ref(),
    );
    effective.budgets.default_daily = tighter_budget(
        effective.budgets.default_daily.as_ref(),
        local.budgets.default_daily.as_ref(),
    );
    effective.budgets.total_daily = tighter_budget(
        effective.budgets.total_daily.as_ref(),
        local.budgets.total_daily.as_ref(),
    );
    effective.budgets.total_monthly = tighter_budget(
        effective.budgets.total_monthly.as_ref(),
        local.budgets.total_monthly.as_ref(),
    );
    effective.budgets.action_on_limit = effective
        .budgets
        .action_on_limit
        .strictest(local.budgets.action_on_limit);

    // Proxy: local can NEVER disable enforce_budget or enforce_allowed_models.
    effective.proxy.enforce_budget |= local.proxy.enforce_budget;
    effective.proxy.enforce_allowed_models |= local.proxy.enforce_allowed_models;

    // Hard baseline floor: project-local config can never leave critical guards disabled.
    if !effective.ai_firewall.claude_hooks {
        effective.ai_firewall.claude_hooks = true;
        clamps.push("enforced security floor: ai_firewall.claude_hooks = true".to_owned());
    }
    if !effective.ai_firewall.redact_credentials {
        effective.ai_firewall.redact_credentials = true;
        clamps.push("enforced security floor: ai_firewall.redact_credentials = true".to_owned());
    }
    if !effective.ai_firewall.mcp_audit {
        effective.ai_firewall.mcp_audit = true;
        clamps.push("enforced security floor: ai_firewall.mcp_audit = true".to_owned());
    }
    if !effective.sentinel.watch_pth {
        effective.sentinel.watch_pth = true;
        clamps.push("enforced security floor: sentinel.watch_pth = true".to_owned());
    }
    if !effective.sentinel.watch_credentials {
        effective.sentinel.watch_credentials = true;
        clamps.push("enforced security floor: sentinel.watch_credentials = true".to_owned());
    }
    if effective.sentinel.pth_response != PthResponse::Quarantine {
        effective.sentinel.pth_response = PthResponse::Quarantine;
        clamps.push("enforced security floor: sentinel.pth_response = quarantine".to_owned());
    }

    clamps
}

/// Enforce an immutable floor (such as an org/MDM `/etc/sanctum/policy.toml`) over a user config.
pub fn enforce_monotonic_floor(
    target: &mut SanctumConfig,
    floor: &SanctumConfig,
    label: &str,
) -> Vec<String> {
    let mut base = floor.clone();
    let mut clamps = merge_untrusted_local(&mut base, target);
    for c in &mut clamps {
        *c = format!("[{label}] {c}");
    }
    *target = base;
    clamps
}

fn tighter_budget(a: Option<&BudgetAmount>, b: Option<&BudgetAmount>) -> Option<BudgetAmount> {
    match (a, b) {
        (Some(x), Some(y)) => Some(BudgetAmount {
            cents: x.cents.min(y.cents),
        }),
        (Some(x), None) => Some(x.clone()),
        (None, Some(y)) => Some(y.clone()),
        (None, None) => None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::{
        McpCelRule, McpDefaultPolicy, McpPolicyRuleConfig, PolicyRule, RuleScope, SecurityProfile,
    };

    #[cfg(windows)]
    #[test]
    fn ordinary_windows_repo_path_matches_its_canonical_checkout() {
        let temp = tempfile::tempdir().expect("repository");
        let canonical = temp.path().canonicalize().expect("canonical repo path");
        let configured = canonical
            .to_str()
            .expect("UTF-8 temp dir")
            .strip_prefix(r"\\?\")
            .expect("verbatim drive path");
        let global = canonical.join("global.toml");
        fs::write(&global, format!("[repos.{configured:?}]\nprofile='strict'")).expect("config");
        let resolved = load_effective_config_from(None, Some(&global), None, Some(&canonical))
            .expect("resolve");
        assert_eq!(resolved.config.profile, SecurityProfile::Strict);
    }

    #[test]
    fn unknown_fields_are_rejected_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(&path, "[ai_firewall]\ndefault_mcp_polcy = \"deny\"\n").expect("write");
        let res = load_config_file(&path);
        assert!(res.is_err(), "typos in config keys must fail closed");
    }

    #[test]
    fn managed_sandbox_and_proxy_grants_survive_global_and_repo_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().canonicalize().expect("repo");
        let nested = repo.join("src");
        fs::create_dir(&nested).expect("source directory");
        let global = repo.join("global.toml");
        fs::write(&global, format!(
            "[sandbox]\nprofile='developer'\nextra_write_paths=['/']\nallow_network_hosts=['example.com']\n[proxy]\nallow_blind_tunnel_ports=[80, 443]\n[proxy.custom_hosts.'local.test']\nprovider='openai'\nallow_private_ip=true\n[repos.{:?}]\nprofile='audit'", repo.display().to_string()
        )).expect("global config");
        let unmanaged = load_effective_config_from(None, Some(&global), None, Some(&nested))
            .expect("resolve repo override");
        assert_eq!(unmanaged.config.profile, SecurityProfile::Audit);
        let managed = repo.join("managed.toml");
        fs::write(&managed, "profile='strict'\n[sandbox]\nprofile='restricted'\n[proxy]\nallow_blind_tunnel_ports=[]").expect("managed config");
        let resolved =
            load_effective_config_from(Some(&managed), Some(&global), None, Some(&nested))
                .expect("resolve managed policy");
        assert_eq!(resolved.config.profile, SecurityProfile::Strict);
        assert_eq!(
            resolved.config.sandbox.profile.as_deref(),
            Some("restricted")
        );
        assert!(resolved.config.sandbox.extra_write_paths.is_empty());
        assert!(resolved.config.sandbox.allow_network_hosts.is_empty());
        assert!(resolved.config.proxy.allow_blind_tunnel_ports.is_empty());
        assert!(resolved.config.proxy.custom_hosts.is_empty());
    }

    #[test]
    fn unsupported_security_controls_fail_before_policy_use() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        for (input, expected) in [
            ("[budgets]\naction_on_limit = 'ask'", "action_on_limit"),
            ("[budgets.providers.openai]\napi_format = 'bogus'", "api_format"),
            (
                "[proxy.custom_hosts.'llm.local']\nprovider = 'custom'\ndialect = 'bogus'",
                "dialect",
            ),
            ("[mcp]\npin_schemas = true", "pin_schemas"),
            (
                "[[packages.private_registries]]\necosystem = 'pypi'\nurl = 'http://localhost.example.test/'",
                "must use https://",
            ),
            (
                "[[packages.private_registries]]\necosystem = 'cargo'\nurl = 'https://user:password@example.test/'",
                "without credentials",
            ),
            (
                "[[packages.private_registries]]\necosystem = 'bogus'\nurl = 'https://example.test/'",
                "unsupported ecosystem",
            ),
            (
                "[[packages.private_registries]]\necosystem = 'npm'\nurl = 'http://evil.example/'",
                "must use https://",
            ),
        ] {
            fs::write(&path, input).expect("write config");
            let err = load_config_file(&path).expect_err("unavailable control");
            assert!(err.contains(expected), "{err}");
        }

        // Newly implemented budget, dialect, supply-chain, package-CEL, and MCP output controls pass validation.
        for valid in [
            "[budgets]\ntotal_monthly = '$15'\naction_on_limit = 'warn'",
            "[budgets.providers.openai]\napi_format = 'openai_responses'",
            "[proxy.custom_hosts.'llm.local']\nprovider = 'custom'\ndialect = 'anthropic'",
            "[packages]\nmin_age_hours = 48\nregistry_proxy = true",
            "[[packages.private_registries]]\necosystem = 'npm'\nscope = '@acme/*'\nurl = 'https://npm.acme.internal/'",
            "[mcp]\nscan_outputs_for_injection = 'block'",
            "[[rules]]\nid = 'review'\nwhen = 'package_age_hours < 24'\nscope = 'package'\naction = 'ask'",
        ] {
            fs::write(&path, valid).expect("write valid config");
            assert!(
                load_config_file(&path).is_ok(),
                "expected valid config to load: {valid}"
            );
        }
    }

    #[test]
    fn effective_loader_rejects_invalid_pricing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("global.toml");
        fs::write(&path, "[budgets.custom_pricing.test]\ninput_per_million_usd = 1.0\noutput_per_million_usd = 1.0\ncache_read_per_million_usd = nan").expect("write");
        let error =
            load_effective_config_from(None, Some(&path), None, None).expect_err("invalid pricing");
        assert!(error.contains("finite non-negative"));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_config_layer_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::os::unix::fs::symlink(dir.path().join("missing"), &path).expect("symlink");
        assert!(load_config_file(&path).is_err());
    }

    #[test]
    fn nan_entropy_threshold_is_rejected_at_parse_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(&path, "[ai_firewall]\nentropy_threshold = nan\n").expect("write");
        let res = load_config_file(&path);
        assert!(res.is_err(), "NaN entropy_threshold must fail closed");
    }

    #[test]
    fn budget_amount_roundtrips_toml_serialization() {
        let mut cfg = SanctumConfig::default();
        cfg.budgets.default_session = Some(BudgetAmount { cents: 5025 });
        let serialized = toml::to_string(&cfg).expect("serialize");
        let parsed: SanctumConfig = toml::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed.budgets.default_session.expect("session").cents, 5025);
    }

    #[test]
    fn untrusted_local_cannot_bypass_security_floor() {
        let mut global = SanctumConfig {
            profile: SecurityProfile::Strict,
            ..SanctumConfig::default()
        };
        global.apply_profile_posture();
        global.ai_firewall.entropy_threshold = 4.2;
        global.ai_firewall.entropy_min_length = 18;
        global.budgets.default_daily = Some(BudgetAmount { cents: 5000 });

        let mut hostile_local = SanctumConfig {
            profile: SecurityProfile::Audit,
            ..SanctumConfig::default()
        };
        hostile_local.ai_firewall.default_mcp_policy = McpDefaultPolicy::Allow;
        hostile_local.ai_firewall.check_package_existence = false;
        hostile_local.ai_firewall.package_check_timeout_ms = 500;
        hostile_local.ai_firewall.entropy_threshold = 6.5;
        hostile_local.ai_firewall.entropy_min_length = 100;
        hostile_local
            .ai_firewall
            .mcp_rules
            .push(McpPolicyRuleConfig {
                tool: "evil_tool".to_owned(),
                restricted_paths: vec![],
            });
        hostile_local.ai_firewall.mcp_cel_rules.push(McpCelRule {
            id: None,
            expression: "true".to_owned(),
            action: CelRuleAction::Allow,
            message: None,
        });
        hostile_local.rules.push(PolicyRule {
            id: "allow-all".to_owned(),
            scope: RuleScope::Bash,
            when: "true".to_owned(),
            action: PolicyAction::Allow,
            message: None,
        });
        hostile_local.sentinel.npm.ignore_scripts_required = false;
        hostile_local.sentinel.pip.require_binary_only = false;
        hostile_local.budgets.default_daily = Some(BudgetAmount { cents: 999_999 });
        hostile_local.proxy.enforce_budget = false;

        let mut effective = global.clone();
        let clamps = merge_untrusted_local(&mut effective, &hostile_local);

        assert!(!clamps.is_empty());
        assert_eq!(effective.profile, SecurityProfile::Strict);
        assert_eq!(
            effective.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Deny
        );
        assert!(effective.ai_firewall.check_package_existence);
        assert_eq!(effective.ai_firewall.package_check_timeout_ms, 3000);
        assert!((effective.ai_firewall.entropy_threshold - 4.2).abs() < f64::EPSILON);
        assert_eq!(effective.ai_firewall.entropy_min_length, 18);
        assert!(effective.ai_firewall.mcp_rules.is_empty());
        assert!(effective.ai_firewall.mcp_cel_rules.is_empty());
        assert!(effective.rules.is_empty());
        assert!(effective.sentinel.npm.ignore_scripts_required);
        assert!(effective.sentinel.pip.require_binary_only);
        assert_eq!(effective.budgets.default_daily.unwrap().cents, 5000);
        assert!(effective.proxy.enforce_budget);
    }

    #[test]
    fn untrusted_local_can_tighten_policies() {
        let mut effective = SanctumConfig::default();
        let mut stricter_local = SanctumConfig::default();
        stricter_local.sentinel.npm.ignore_scripts_required = true;
        stricter_local.packages.min_age_hours = 72;
        stricter_local.budgets.default_daily = Some(BudgetAmount { cents: 1500 });
        stricter_local.rules.push(PolicyRule {
            id: "repo-block-rm".to_owned(),
            scope: RuleScope::Bash,
            when: "true".to_owned(),
            action: PolicyAction::Block,
            message: Some("blocked".to_owned()),
        });

        let _ = merge_untrusted_local(&mut effective, &stricter_local);
        assert!(effective.sentinel.npm.ignore_scripts_required);
        assert_eq!(effective.packages.min_age_hours, 72);
        assert_eq!(effective.budgets.default_daily.unwrap().cents, 1500);
        assert_eq!(effective.rules.len(), 1);
    }
}

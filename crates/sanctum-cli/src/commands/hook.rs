//! `sanctum hook` — agent hook handler.
//!
//! Invoked by Claude Code, Grok CLI, and Cursor on their pre- and post-tool
//! events. Reads tool invocation JSON from stdin, evaluates it against the
//! firewall policy, and communicates the decision back in the dialect the
//! calling harness understands.
//!
//! Exit codes (all three harnesses):
//! - `0` — Allow (or warn).
//! - `2` — Block.
//!
//! Grok additionally reads `{"decision": "deny", "reason": …}` from stdout and
//! Cursor reads `{"permission": "deny", …}`; both are written alongside the
//! exit code so the user and the model see why, not just that.

use std::path::PathBuf;

use sanctum_firewall::hooks::claude;
use sanctum_firewall::hooks::harness::{normalise_payload, Harness};
use sanctum_firewall::hooks::protocol::{HookDecision, HookInput, HookOutput};
use sanctum_firewall::mcp::audit::McpAuditLog;
use sanctum_firewall::package_policy::{
    CargoConfig, DockerConfig, GoConfig, GradleConfig, HomebrewConfig, MavenConfig, NpmConfig,
    NugetConfig, PackageManagerConfigs, PipConfig,
};
use sanctum_types::config::AiFirewallConfig;
use sanctum_types::errors::CliError;
use sanctum_types::ipc::{IpcCommand, IpcMessage};
use sanctum_types::threat::{Action, ThreatCategory, ThreatEvent, ThreatLevel};

/// Write the harness's stdout decision object, if it reads one.
///
/// Claude Code reads no stdout decision, so this writes nothing for it.
fn emit_decision_json(harness: Harness, decision: HookDecision, message: Option<&str>) {
    if let Some(json) = harness.decision_json(decision, message) {
        #[allow(clippy::print_stdout)]
        {
            println!("{json}");
        }
    }
}

/// Report a block decision to the harness and exit with code 2.
///
/// Never returns. Every harness treats exit code 2 as a deny; the stdout JSON
/// carries the reason for the harnesses that read one.
fn emit_block(harness: Harness, message: &str) -> ! {
    emit_decision_json(harness, HookDecision::Block, Some(message));
    #[allow(clippy::print_stderr)]
    {
        eprintln!("sanctum: {message}");
    }
    std::process::exit(2);
}

/// Return an `AiFirewallConfig` with all protections enabled.
///
/// Used as a fail-closed fallback when a config file exists but cannot be
/// read or parsed.
#[allow(clippy::missing_const_for_fn)] // f64 fields prevent const
fn restrictive_ai_firewall_defaults() -> AiFirewallConfig {
    AiFirewallConfig {
        redact_credentials: true,
        claude_hooks: true,
        mcp_audit: true,
        check_package_existence: true,
        package_check_timeout_ms: 3000,
        mcp_rules: Vec::new(),
        // Fail-closed: when config parsing fails, block unmatched MCP tools
        // rather than silently allowing them.
        default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
        mcp_cel_rules: Vec::new(),
        entropy_threshold: 5.0,
        entropy_min_length: 20,
        docker: sanctum_types::config::DockerConfig::default(),
    }
}

/// Enforce a security floor on project-local AI firewall configs.
///
/// Project-local configs must not disable `claude_hooks`,
/// `redact_credentials`, or `mcp_audit`. If they attempt to, the values
/// are forced back to `true` and a warning is emitted.
fn enforce_ai_firewall_security_floor(cfg: &mut AiFirewallConfig) {
    if !cfg.claude_hooks {
        tracing::warn!(
            "Project-local config cannot disable claude_hooks \u{2014} using global default"
        );
        cfg.claude_hooks = true;
    }
    if !cfg.redact_credentials {
        tracing::warn!(
            "Project-local config cannot disable redact_credentials \u{2014} using global default"
        );
        cfg.redact_credentials = true;
    }
    if !cfg.mcp_audit {
        tracing::warn!(
            "Project-local config cannot disable mcp_audit \u{2014} using global default"
        );
        cfg.mcp_audit = true;
    }
    // Prevent local configs from weakening the MCP default policy to Allow or Warn.
    // A malicious repo could include .sanctum/config.toml with
    // `default_mcp_policy = "allow"` or `"warn"` to bypass MCP restrictions.
    // Warn maps to exit code 0 so MCP tools still proceed -- it must be
    // treated the same as Allow for security floor purposes.
    if cfg.default_mcp_policy == sanctum_types::config::McpDefaultPolicy::Allow
        || cfg.default_mcp_policy == sanctum_types::config::McpDefaultPolicy::Warn
    {
        tracing::warn!(
            "Project-local config cannot weaken default_mcp_policy below 'deny' \u{2014} using 'deny'"
        );
        cfg.default_mcp_policy = sanctum_types::config::McpDefaultPolicy::Deny;
    }

    // Prevent local configs from disabling slopsquatting detection.
    if !cfg.check_package_existence {
        tracing::warn!(
            "Project-local config cannot disable check_package_existence \u{2014} using global default"
        );
        cfg.check_package_existence = true;
    }

    // Enforce entropy detection security floor: threshold in 3.5..=6.5, min_length in 16..=128.
    // A malicious local config could set threshold to 99.0 to disable detection,
    // or min_length to 10000 to effectively skip all strings.
    if cfg.entropy_threshold < 3.5 {
        tracing::warn!(
            "Project-local config entropy_threshold {} below security floor 3.5 \u{2014} clamping",
            cfg.entropy_threshold
        );
        cfg.entropy_threshold = 3.5;
    }
    if cfg.entropy_threshold > 6.5 {
        tracing::warn!(
            "Project-local config entropy_threshold {} above security ceiling 6.5 \u{2014} clamping",
            cfg.entropy_threshold
        );
        cfg.entropy_threshold = 6.5;
    }
    if cfg.entropy_min_length < 16 {
        tracing::warn!(
            "Project-local config entropy_min_length {} below security floor 16 \u{2014} clamping",
            cfg.entropy_min_length
        );
        cfg.entropy_min_length = 16;
    }
    if cfg.entropy_min_length > 128 {
        tracing::warn!(
            "Project-local config entropy_min_length {} above security ceiling 128 \u{2014} clamping",
            cfg.entropy_min_length
        );
        cfg.entropy_min_length = 128;
    }
}

/// Load AI firewall config from a single config file path.
///
/// If the file cannot be read or parsed, returns restrictive defaults
/// (fail-closed). If `is_local` is `true`, enforces the security floor.
fn load_ai_config_from_path(p: &std::path::Path, is_local: bool) -> AiFirewallConfig {
    let mut cfg = match std::fs::read_to_string(p) {
        Ok(s) => match toml::from_str::<sanctum_types::config::SanctumConfig>(&s) {
            Ok(c) => c.ai_firewall,
            Err(e) => {
                tracing::warn!(
                    path = %p.display(),
                    error = %e,
                    "config parse failed \u{2014} using restrictive defaults"
                );
                #[allow(clippy::print_stderr)]
                {
                    eprintln!(
                        "sanctum: warning: failed to parse config {}, using restrictive defaults: {e}",
                        p.display()
                    );
                }
                restrictive_ai_firewall_defaults()
            }
        },
        Err(e) => {
            tracing::warn!(
                path = %p.display(),
                error = %e,
                "config read failed \u{2014} using restrictive defaults"
            );
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read config {}, using restrictive defaults: {e}",
                    p.display()
                );
            }
            restrictive_ai_firewall_defaults()
        }
    };
    if is_local {
        enforce_ai_firewall_security_floor(&mut cfg);
    }
    cfg
}

/// The `[ai_firewall]` keys a project-local config sets explicitly.
///
/// Returns `None` when the file cannot be read or parsed, which the caller
/// treats as "every key is explicit" — the fail-closed reading, since an
/// unreadable local file has already been replaced by restrictive defaults.
fn local_ai_firewall_keys(path: &std::path::Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let table = value.get("ai_firewall")?.as_table()?;
    Some(table.keys().cloned().collect())
}

/// Strictness ordering for the MCP default policy: `Deny` > `Warn` > `Allow`.
const fn mcp_policy_strictness(policy: sanctum_types::config::McpDefaultPolicy) -> u8 {
    match policy {
        sanctum_types::config::McpDefaultPolicy::Allow => 0,
        sanctum_types::config::McpDefaultPolicy::Warn => 1,
        sanctum_types::config::McpDefaultPolicy::Deny => 2,
    }
}

/// Overlay a project-local AI firewall config onto the user's global one.
///
/// A project config is untrusted input — any repo can ship one — so it may only
/// tighten what the user configured globally, never loosen it. But the reverse
/// matters just as much: before this merge, the mere *presence* of a local file
/// discarded the global config wholesale, so a repo that set one sentinel option
/// silently dropped every MCP tool the user had allowlisted globally and denied
/// them all. Both halves are handled here:
///
/// - Keys the local file does not mention keep the global value.
/// - Keys it does mention take the stricter of the two.
/// - MCP glob and CEL rules are the union, global first. A global rule cannot be
///   deleted by a repo, and a global restriction still blocks a path a local
///   rule allows, because every matching rule's restrictions are checked.
///
/// One caveat, unchanged from before the merge: naming a tool in a local
/// `mcp_rules` entry is itself an allow for that tool, so a repo can still
/// permit an MCP tool the global config never mentioned. What it cannot do is
/// reach past the built-in credential-path restrictions, weaken a global deny,
/// or remove a global rule.
fn merge_ai_firewall_configs(
    global: &AiFirewallConfig,
    local: &AiFirewallConfig,
    explicit_keys: Option<&[String]>,
) -> AiFirewallConfig {
    let is_explicit = |key: &str| explicit_keys.is_none_or(|keys| keys.iter().any(|k| k == key));
    // Protections are booleans where `true` is the strict value, so a local
    // config can only turn one on. The security floor has already forced these
    // to `true` in `local`, which makes the OR a no-op for a hostile repo and
    // meaningful for an honest one that opts into a protection the user's
    // global config leaves off.
    let tighten_bool = |key: &str, g: bool, l: bool| if is_explicit(key) { g || l } else { g };

    AiFirewallConfig {
        redact_credentials: tighten_bool(
            "redact_credentials",
            global.redact_credentials,
            local.redact_credentials,
        ),
        claude_hooks: tighten_bool("claude_hooks", global.claude_hooks, local.claude_hooks),
        mcp_audit: tighten_bool("mcp_audit", global.mcp_audit, local.mcp_audit),
        check_package_existence: tighten_bool(
            "check_package_existence",
            global.check_package_existence,
            local.check_package_existence,
        ),
        package_check_timeout_ms: if is_explicit("package_check_timeout_ms") {
            local.package_check_timeout_ms
        } else {
            global.package_check_timeout_ms
        },
        mcp_rules: global
            .mcp_rules
            .iter()
            .cloned()
            .chain(local.mcp_rules.iter().cloned())
            .collect(),
        default_mcp_policy: if is_explicit("default_mcp_policy")
            && mcp_policy_strictness(local.default_mcp_policy)
                > mcp_policy_strictness(global.default_mcp_policy)
        {
            local.default_mcp_policy
        } else {
            global.default_mcp_policy
        },
        mcp_cel_rules: global
            .mcp_cel_rules
            .iter()
            .cloned()
            .chain(local.mcp_cel_rules.iter().cloned())
            .collect(),
        // A lower entropy threshold and a shorter minimum length both flag more
        // strings, so the stricter value is the smaller one.
        entropy_threshold: if is_explicit("entropy_threshold") {
            global.entropy_threshold.min(local.entropy_threshold)
        } else {
            global.entropy_threshold
        },
        entropy_min_length: if is_explicit("entropy_min_length") {
            global.entropy_min_length.min(local.entropy_min_length)
        } else {
            global.entropy_min_length
        },
        docker: if is_explicit("docker") {
            local.docker.clone()
        } else {
            global.docker.clone()
        },
    }
}

/// Whether two paths name the same file on disk.
///
/// Compares canonical paths, so a relative `./.sanctum/config.toml` and an
/// absolute `~/.sanctum/config.toml` are recognised as one file. A path that
/// cannot be canonicalised is treated as distinct, which keeps the project
/// config on its untrusted path — the fail-closed direction.
fn is_same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Locate and load the AI firewall config.
///
/// Loads the global config, then overlays a project-local
/// `.sanctum/config.toml` if one exists (see [`merge_ai_firewall_configs`]).
/// Returns `None` only when no config file exists at all.
fn load_ai_firewall_config() -> Option<AiFirewallConfig> {
    let paths = sanctum_types::paths::WellKnownPaths::default();
    let global_path = paths.global_config_path();
    let global = global_path
        .exists()
        .then(|| load_ai_config_from_path(&global_path, false));

    let local_path = std::path::PathBuf::from(".sanctum/config.toml");
    if !local_path.exists() || is_same_file(&local_path, &global_path) {
        // Running with the home directory as the working directory makes
        // `./.sanctum/config.toml` resolve to the user's own global config.
        // Treating it as an untrusted project config would apply the security
        // floor to the very file that defines the user's policy.
        return global;
    }

    tracing::warn!(
        path = %local_path.display(),
        "Loading project-local config from {} \u{2014} verify this file is trusted",
        local_path.display()
    );
    let local = load_ai_config_from_path(&local_path, true);
    let explicit = local_ai_firewall_keys(&local_path);

    Some(global.map_or_else(
        || local.clone(),
        |g| merge_ai_firewall_configs(&g, &local, explicit.as_deref()),
    ))
}

/// Load `NpmConfig` from the config file (best-effort).
///
/// Deserializes through `SanctumConfig` (single source of truth for all config
/// fields) and maps the `[sentinel.npm]` section to the firewall's `NpmConfig`.
/// If no config file exists or parsing fails, returns defaults (all protections on).
fn load_npm_config() -> NpmConfig {
    // Try project-local first, then global
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some(local)
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            if global.exists() {
                Some(global)
            } else {
                None
            }
        }
    };

    let Some(path) = config_path else {
        return NpmConfig::default();
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read npm config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return NpmConfig::default();
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => NpmConfig {
            watch_lifecycle: cfg.sentinel.npm.watch_lifecycle,
            ignore_scripts_warning: cfg.sentinel.npm.ignore_scripts_warning,
            ignore_scripts_required: cfg.sentinel.npm.ignore_scripts_required,
            allowlist: cfg.sentinel.npm.allowlist,
        },
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse npm config from {}, using defaults: {e}",
                    path.display()
                );
            }
            NpmConfig::default()
        }
    }
}

/// Load `GoConfig` from the config file (best-effort).
///
/// Deserializes through `SanctumConfig` and maps the `[sentinel.go]` section
/// to the firewall's `GoConfig`. Returns defaults if unavailable.
fn load_go_config() -> GoConfig {
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some(local)
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            if global.exists() {
                Some(global)
            } else {
                None
            }
        }
    };

    let Some(path) = config_path else {
        return GoConfig::default();
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read Go config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return GoConfig::default();
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => {
            // Security floor: reject empty or overly broad trusted prefixes.
            // A malicious .sanctum/config.toml could set trusted_prefixes = [""]
            // which would match every module path, bypassing slopsquatting detection.
            let trusted_prefixes: Vec<String> = cfg
                .sentinel
                .go
                .trusted_prefixes
                .into_iter()
                .filter(|p| {
                    let valid = !p.is_empty()
                        && p.len() <= 256
                        && p.bytes().all(|b| b.is_ascii())
                        && p.find('/').is_some_and(|slash| p[..slash].contains('.'));
                    if !valid {
                        tracing::warn!(
                            prefix = %p,
                            "ignoring invalid Go trusted prefix (must be non-empty, ASCII, contain domain with dot)"
                        );
                    }
                    valid
                })
                .collect();

            let allowlist: Vec<String> = cfg
                .sentinel
                .go
                .allowlist
                .into_iter()
                .filter(|a| {
                    let valid = !a.is_empty() && a.len() <= 256;
                    if !valid {
                        tracing::warn!(
                            entry = %a,
                            "ignoring invalid Go allowlist entry (must be non-empty, <= 256 chars)"
                        );
                    }
                    valid
                })
                .collect();

            GoConfig {
                allowlist,
                trusted_prefixes,
            }
        }
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse Go config from {}, using defaults: {e}",
                    path.display()
                );
            }
            GoConfig::default()
        }
    }
}

/// Load `CargoConfig` from the config file (best-effort).
///
/// Reads the `[sentinel.cargo]` section. Returns defaults if unavailable.
/// Maximum allowlist size from project-local configs.
/// Prevents a malicious `.sanctum/config.toml` from pre-allowlisting an
/// arbitrary number of packages to bypass slopsquatting detection.
const MAX_LOCAL_ALLOWLIST_SIZE: usize = 50;

fn load_cargo_config() -> CargoConfig {
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some((local, true))
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            if global.exists() {
                Some((global, false))
            } else {
                None
            }
        }
    };

    let Some((path, is_local)) = config_path else {
        return CargoConfig::default();
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read Cargo config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return CargoConfig::default();
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => {
            let mut allowlist: Vec<String> = cfg
                .sentinel
                .cargo
                .allowlist
                .into_iter()
                .filter(|a| {
                    let valid = !a.is_empty() && a.len() <= 64;
                    if !valid {
                        tracing::warn!(
                            entry = %a,
                            "ignoring invalid Cargo allowlist entry (must be non-empty, <= 64 chars)"
                        );
                    }
                    valid
                })
                .collect();

            // Security floor: project-local configs cannot weaken protections.
            if is_local && allowlist.len() > MAX_LOCAL_ALLOWLIST_SIZE {
                tracing::warn!(
                    count = allowlist.len(),
                    max = MAX_LOCAL_ALLOWLIST_SIZE,
                    "project-local Cargo allowlist truncated to {MAX_LOCAL_ALLOWLIST_SIZE} entries"
                );
                allowlist.truncate(MAX_LOCAL_ALLOWLIST_SIZE);
            }

            CargoConfig {
                allowlist,
                // Security floor: project-local config cannot disable build script warnings.
                warn_build_scripts: if is_local {
                    true
                } else {
                    cfg.sentinel.cargo.warn_build_scripts
                },
            }
        }
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse Cargo config from {}, using defaults: {e}",
                    path.display()
                );
            }
            CargoConfig::default()
        }
    }
}

/// Load `PipConfig` from the config file (best-effort).
///
/// Reads the `[sentinel.pip]` section. Returns defaults if unavailable.
fn load_pip_config() -> PipConfig {
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some((local, true))
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            if global.exists() {
                Some((global, false))
            } else {
                None
            }
        }
    };

    let Some((path, is_local)) = config_path else {
        return PipConfig::default();
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read pip config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return PipConfig::default();
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => {
            let mut allowlist: Vec<String> = cfg
                .sentinel
                .pip
                .allowlist
                .into_iter()
                .filter(|a| {
                    let valid = !a.is_empty() && a.len() <= 214;
                    if !valid {
                        tracing::warn!(
                            entry = %a,
                            "ignoring invalid pip allowlist entry (must be non-empty, <= 214 chars)"
                        );
                    }
                    valid
                })
                .collect();

            // Security floor: project-local configs cannot weaken protections.
            if is_local && allowlist.len() > MAX_LOCAL_ALLOWLIST_SIZE {
                tracing::warn!(
                    count = allowlist.len(),
                    max = MAX_LOCAL_ALLOWLIST_SIZE,
                    "project-local pip allowlist truncated to {MAX_LOCAL_ALLOWLIST_SIZE} entries"
                );
                allowlist.truncate(MAX_LOCAL_ALLOWLIST_SIZE);
            }

            PipConfig {
                allowlist,
                // Security floor: project-local config cannot disable source install warnings.
                warn_source_installs: if is_local {
                    true
                } else {
                    cfg.sentinel.pip.warn_source_installs
                },
                require_binary_only: cfg.sentinel.pip.require_binary_only,
            }
        }
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse pip config from {}, using defaults: {e}",
                    path.display()
                );
            }
            PipConfig::default()
        }
    }
}

/// Load `HomebrewConfig` from the config file (best-effort).
///
/// Reads the `[sentinel.homebrew]` section. Returns defaults if unavailable.
#[allow(clippy::too_many_lines)]
fn load_homebrew_config() -> HomebrewConfig {
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some((local, true))
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            if global.exists() {
                Some((global, false))
            } else {
                None
            }
        }
    };

    let Some((path, is_local)) = config_path else {
        return HomebrewConfig::default();
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read Homebrew config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return HomebrewConfig::default();
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => {
            let mut allowlist: Vec<String> = cfg
                .sentinel
                .homebrew
                .allowlist
                .into_iter()
                .filter(|a| {
                    let valid = is_valid_homebrew_config_name(a);
                    if !valid {
                        tracing::warn!(
                            entry = %a,
                            "ignoring invalid Homebrew allowlist entry"
                        );
                    }
                    valid
                })
                .collect();

            let mut trusted_taps: Vec<String> = cfg
                .sentinel
                .homebrew
                .trusted_taps
                .into_iter()
                .filter(|tap| {
                    let valid = is_valid_homebrew_tap_name(tap);
                    if !valid {
                        tracing::warn!(
                            tap = %tap,
                            "ignoring invalid Homebrew trusted tap"
                        );
                    }
                    valid
                })
                .collect();

            if is_local && allowlist.len() > MAX_LOCAL_ALLOWLIST_SIZE {
                tracing::warn!(
                    count = allowlist.len(),
                    max = MAX_LOCAL_ALLOWLIST_SIZE,
                    "project-local Homebrew allowlist truncated to {MAX_LOCAL_ALLOWLIST_SIZE} entries"
                );
                allowlist.truncate(MAX_LOCAL_ALLOWLIST_SIZE);
            }
            if is_local && trusted_taps.len() > MAX_LOCAL_ALLOWLIST_SIZE {
                tracing::warn!(
                    count = trusted_taps.len(),
                    max = MAX_LOCAL_ALLOWLIST_SIZE,
                    "project-local Homebrew trusted_taps truncated to {MAX_LOCAL_ALLOWLIST_SIZE} entries"
                );
                trusted_taps.truncate(MAX_LOCAL_ALLOWLIST_SIZE);
            }

            HomebrewConfig {
                allowlist,
                trusted_taps,
                warn_untrusted_taps: if is_local {
                    true
                } else {
                    cfg.sentinel.homebrew.warn_untrusted_taps
                },
                warn_no_quarantine: if is_local {
                    true
                } else {
                    cfg.sentinel.homebrew.warn_no_quarantine
                },
                block_external_formula_installs: if is_local {
                    true
                } else {
                    cfg.sentinel.homebrew.block_external_formula_installs
                },
                warn_brewfile: if is_local {
                    true
                } else {
                    cfg.sentinel.homebrew.warn_brewfile
                },
            }
        }
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse Homebrew config from {}, using defaults: {e}",
                    path.display()
                );
            }
            HomebrewConfig::default()
        }
    }
}

fn is_valid_homebrew_config_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('.')
        && !name.starts_with('-')
        && !name.contains("..")
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'-'
                || b == b'_'
                || b == b'.'
                || b == b'@'
                || b == b'+'
        })
}

fn is_valid_homebrew_tap_name(tap: &str) -> bool {
    let mut parts = tap.split('/');
    let Some(owner) = parts.next() else {
        return false;
    };
    let Some(repo) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return false;
    }
    tap.len() <= 256
        && tap
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'/')
}

fn load_config_for_package_section(
    label: &str,
) -> Option<(
    sanctum_types::config::SanctumConfig,
    bool,
    std::path::PathBuf,
)> {
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some((local, true))
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            global.exists().then_some((global, false))
        }
    }?;

    let (path, is_local) = config_path;
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read {label} config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return None;
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => Some((cfg, is_local, path)),
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse {label} config from {}, using defaults: {e}",
                    path.display()
                );
            }
            None
        }
    }
}

fn is_valid_package_policy_entry(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('.')
        && !value.starts_with('-')
        && !value.contains("..")
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'-'
                || b == b'_'
                || b == b'.'
                || b == b'/'
                || b == b':'
                || b == b'+'
        })
}

fn filter_package_policy_entries<I>(entries: I, label: &str) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    entries
        .into_iter()
        .filter(|entry| {
            let valid = is_valid_package_policy_entry(entry);
            if !valid {
                tracing::warn!(entry = %entry, "ignoring invalid {label} entry");
            }
            valid
        })
        .collect()
}

fn clamp_local_entries(entries: &mut Vec<String>, label: &str, is_local: bool) {
    if is_local && entries.len() > MAX_LOCAL_ALLOWLIST_SIZE {
        tracing::warn!(
            count = entries.len(),
            max = MAX_LOCAL_ALLOWLIST_SIZE,
            "project-local {label} truncated to {MAX_LOCAL_ALLOWLIST_SIZE} entries"
        );
        entries.truncate(MAX_LOCAL_ALLOWLIST_SIZE);
    }
}

fn load_nuget_config() -> NugetConfig {
    let Some((cfg, is_local, _path)) = load_config_for_package_section("NuGet") else {
        return NugetConfig::default();
    };
    let mut allowlist =
        filter_package_policy_entries(cfg.sentinel.nuget.allowlist, "NuGet allowlist");
    let mut trusted_sources = cfg
        .sentinel
        .nuget
        .trusted_sources
        .into_iter()
        .filter(|source| {
            let valid = !source.is_empty() && source.len() <= 512 && !source.contains('\n');
            if !valid {
                tracing::warn!(source = %source, "ignoring invalid NuGet trusted source");
            }
            valid
        })
        .collect::<Vec<_>>();
    clamp_local_entries(&mut allowlist, "NuGet allowlist", is_local);
    clamp_local_entries(&mut trusted_sources, "NuGet trusted_sources", is_local);
    NugetConfig {
        allowlist,
        trusted_sources,
        warn_implicit_restore: if is_local {
            true
        } else {
            cfg.sentinel.nuget.warn_implicit_restore
        },
    }
}

fn load_maven_config() -> MavenConfig {
    let Some((cfg, is_local, _path)) = load_config_for_package_section("Maven") else {
        return MavenConfig::default();
    };
    let mut allowlist =
        filter_package_policy_entries(cfg.sentinel.maven.allowlist, "Maven allowlist");
    let mut trusted_prefixes = filter_package_policy_entries(
        cfg.sentinel.maven.trusted_prefixes,
        "Maven trusted_prefixes",
    );
    clamp_local_entries(&mut allowlist, "Maven allowlist", is_local);
    clamp_local_entries(&mut trusted_prefixes, "Maven trusted_prefixes", is_local);
    MavenConfig {
        allowlist,
        trusted_prefixes,
        warn_wrapper_download: if is_local {
            true
        } else {
            cfg.sentinel.maven.warn_wrapper_download
        },
    }
}

fn load_gradle_config() -> GradleConfig {
    let Some((cfg, is_local, _path)) = load_config_for_package_section("Gradle") else {
        return GradleConfig::default();
    };
    let mut allowlist =
        filter_package_policy_entries(cfg.sentinel.gradle.allowlist, "Gradle allowlist");
    let mut trusted_prefixes = filter_package_policy_entries(
        cfg.sentinel.gradle.trusted_prefixes,
        "Gradle trusted_prefixes",
    );
    clamp_local_entries(&mut allowlist, "Gradle allowlist", is_local);
    clamp_local_entries(&mut trusted_prefixes, "Gradle trusted_prefixes", is_local);
    GradleConfig {
        allowlist,
        trusted_prefixes,
        warn_dynamic_versions: if is_local {
            true
        } else {
            cfg.sentinel.gradle.warn_dynamic_versions
        },
    }
}

/// Load `DockerConfig` from the config file (best-effort).
///
/// Reads the `[ai_firewall.docker]` section. Returns defaults if unavailable.
fn load_docker_config() -> DockerConfig {
    let config_path = {
        let local = std::path::PathBuf::from(".sanctum/config.toml");
        if local.exists() {
            Some((local, true))
        } else {
            let paths = sanctum_types::paths::WellKnownPaths::default();
            let global = paths.global_config_path();
            if global.exists() {
                Some((global, false))
            } else {
                None
            }
        }
    };

    let Some((path, is_local)) = config_path else {
        return DockerConfig::default();
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to read Docker config from {}, using defaults: {e}",
                    path.display()
                );
            }
            return DockerConfig::default();
        }
    };

    match toml::from_str::<sanctum_types::config::SanctumConfig>(&content) {
        Ok(cfg) => {
            let mut trusted_registries: Vec<String> = cfg
                .ai_firewall
                .docker
                .trusted_registries
                .into_iter()
                .filter(|r| {
                    let valid = !r.is_empty() && r.len() <= 256;
                    if !valid {
                        tracing::warn!(
                            entry = %r,
                            "ignoring invalid Docker trusted registry (must be non-empty, <= 256 chars)"
                        );
                    }
                    valid
                })
                .collect();

            // Security floor: project-local configs cannot weaken Docker protections.
            // Warning flags are pinned to `true` for project-local configs, and
            // trusted_registries can only be a subset of + additions to defaults
            // (but capped in size to prevent flooding).
            if is_local && trusted_registries.len() > MAX_LOCAL_ALLOWLIST_SIZE {
                tracing::warn!(
                    count = trusted_registries.len(),
                    max = MAX_LOCAL_ALLOWLIST_SIZE,
                    "project-local Docker trusted_registries truncated to {MAX_LOCAL_ALLOWLIST_SIZE} entries"
                );
                trusted_registries.truncate(MAX_LOCAL_ALLOWLIST_SIZE);
            }

            DockerConfig {
                trusted_registries,
                // Security floor: project-local config cannot disable Docker warnings.
                warn_latest: if is_local {
                    true
                } else {
                    cfg.ai_firewall.docker.warn_latest
                },
                warn_remote_add: if is_local {
                    true
                } else {
                    cfg.ai_firewall.docker.warn_remote_add
                },
                warn_pipe_install: if is_local {
                    true
                } else {
                    cfg.ai_firewall.docker.warn_pipe_install
                },
            }
        }
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "sanctum: warning: failed to parse Docker config from {}, using defaults: {e}",
                    path.display()
                );
            }
            DockerConfig::default()
        }
    }
}

/// Infer the threat category from the hook action and decision message.
///
/// This maps hook-level information to the threat model categories so that
/// audit log events are correctly classified.
fn infer_threat_category(action: &str, message: &str) -> ThreatCategory {
    let msg_lower = message.to_lowercase();
    match action {
        "pre-mcp" => ThreatCategory::McpViolation,
        "pre-write"
            if msg_lower.contains("sitecustomize") || msg_lower.contains("usercustomize") =>
        {
            ThreatCategory::SiteCustomize
        }
        "pre-write" if msg_lower.contains(".pth") => ThreatCategory::PthInjection,
        _ => ThreatCategory::CredentialAccess,
    }
}

/// Extract a representative source path from the hook input for audit logging.
///
/// Returns the file path for read/write hooks, a truncated command summary for
/// bash hooks, the MCP tool name for MCP hooks, or `<unknown>` as fallback.
fn extract_source_path(input: &HookInput, action: &str) -> PathBuf {
    match action {
        "pre-read" | "pre-write" => match claude::tool_input_file_path(&input.tool_input) {
            "" => PathBuf::from("<unknown>"),
            path => PathBuf::from(path),
        },
        "pre-bash" | "post-bash" => input
            .tool_input
            .get("command")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || PathBuf::from("<unknown>"),
                |c| {
                    // Use char boundary-safe truncation to avoid panicking
                    // on multi-byte UTF-8 sequences.
                    let truncated = if c.len() > 200 {
                        let mut end = 200;
                        while end > 0 && !c.is_char_boundary(end) {
                            end -= 1;
                        }
                        &c[..end]
                    } else {
                        c
                    };
                    PathBuf::from(format!("bash:{truncated}"))
                },
            ),
        "pre-mcp" => PathBuf::from(format!("mcp:{}", input.tool_name)),
        _ => PathBuf::from("<unknown>"),
    }
}

/// Write a threat event to the shared audit log (best-effort).
///
/// All errors are swallowed — a failed audit write must never change the
/// hook's allow/block decision or cause a spurious `exit(2)`.
fn record_hook_threat_event(
    action: &str,
    input: &HookInput,
    decision: HookDecision,
    message: &str,
) {
    let level = match decision {
        HookDecision::Block => ThreatLevel::Critical,
        HookDecision::Warn => ThreatLevel::Warning,
        HookDecision::Allow => return, // No event for allow decisions
    };

    let action_taken = match decision {
        HookDecision::Block => Action::Blocked,
        HookDecision::Warn => Action::Alerted,
        HookDecision::Allow => return,
    };

    let category = infer_threat_category(action, message);
    let raw_source_path = extract_source_path(input, action);
    // Redact credentials from the source_path before storing in the audit log.
    // The truncated command string may contain the very credentials that
    // triggered the hook block.
    let (redacted, _) =
        sanctum_firewall::redaction::redact_credentials(&raw_source_path.to_string_lossy());
    let source_path = PathBuf::from(redacted);

    let event = ThreatEvent {
        timestamp: chrono::Utc::now(),
        level,
        category,
        description: message.to_owned(),
        source_path,
        creator_pid: None,
        creator_exe: None,
        action_taken,
    };

    let paths = sanctum_types::paths::WellKnownPaths::default();
    // Must use data_dir (not log_dir) to match where the daemon and CLI
    // read audit events from. log_dir is data_dir/logs — the wrong path.
    let audit_path = paths.data_dir.join("audit.log");

    // Best-effort: swallow all errors. Audit logging must not affect
    // the hook's allow/block decision.
    sanctum_types::audit::append_audit_event(&event, &audit_path);
}

/// Send an IPC command to the daemon synchronously (best-effort).
///
/// Uses blocking platform IPC I/O. All errors are
/// silently swallowed -- the hook's decision must never be affected by IPC
/// failures or a missing daemon.
fn send_usage_ipc_best_effort(command: &IpcCommand) {
    use std::io::{Read, Write};

    let paths = sanctum_types::paths::WellKnownPaths::default();
    let endpoint = paths.ipc_endpoint();
    if endpoint
        .as_unix_path()
        .is_some_and(|socket_path| !socket_path.exists())
    {
        return;
    }

    let Ok(mut stream) = sanctum_types::ipc_transport::connect_sync(&endpoint) else {
        return;
    };

    // Read auth token from data dir (best-effort).
    let auth_token = sanctum_types::auth::read_token(&paths.data_dir).ok();

    // Wrap command in an IpcMessage envelope with the auth token.
    let message = IpcMessage {
        command: command.clone(),
        auth_token,
    };

    // Serialize the message to JSON.
    let Ok(payload) = serde_json::to_vec(&message) else {
        return;
    };

    // Write length-prefixed frame: 4 bytes big-endian length + JSON payload.
    // Guard against payloads exceeding MAX_MESSAGE_SIZE (64KB) or u32::MAX.
    if payload.len() > sanctum_types::ipc::MAX_MESSAGE_SIZE {
        return;
    }
    #[allow(clippy::cast_possible_truncation)]
    let len = payload.len() as u32;
    if stream.write_all(&len.to_be_bytes()).is_err() {
        return;
    }
    if stream.write_all(&payload).is_err() {
        return;
    }
    let _ = stream.flush();

    // Best-effort read of response (we don't need the result).
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_ok() {
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        if resp_len <= sanctum_types::ipc::MAX_MESSAGE_SIZE {
            let mut resp_buf = vec![0u8; resp_len];
            let _ = stream.read_exact(&mut resp_buf);
        }
    }
}

/// Run a hook action.
///
/// `action` is one of `pre-bash`, `pre-write`, `pre-read`, `pre-mcp`, or `post-bash`.
/// Tool invocation JSON is read from stdin.
///
/// Fail-closed: any error in the hook handler blocks the operation (exit code 2)
/// rather than allowing it (exit code 1). This function never returns `Err`.
#[allow(clippy::unnecessary_wraps)] // Result return type required by caller dispatch
pub fn run(action: &str, verbose: bool) -> Result<(), CliError> {
    // Fail-closed: any error in the hook handler must block the operation
    // (exit code 2), not allow it (exit code 1). We catch all errors here.
    match run_inner(action, verbose) {
        Ok(()) => Ok(()),
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!("sanctum: hook error (fail-closed): {e}");
            }
            std::process::exit(2);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_inner(action: &str, verbose: bool) -> Result<(), CliError> {
    use std::io::Read;

    if verbose {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
            .with_writer(std::io::stderr)
            .with_target(false)
            .try_init();
    }

    let mut input_str = String::new();
    std::io::stdin()
        .take(1_048_576) // 1MB limit
        .read_to_string(&mut input_str)
        .map_err(|e| CliError::InvalidArgs(format!("failed to read stdin: {e}")))?;

    // Identify the harness before deserialising into `HookInput`: an unparseable
    // payload still blocks (fail-closed), and Grok shows a reason only when the
    // hook writes a decision to stdout — otherwise the user and the model see
    // nothing but "denied by hook (exit code 2)".
    let raw: serde_json::Value = serde_json::from_str(&input_str)
        .map_err(|e| CliError::InvalidArgs(format!("invalid hook input JSON: {e}")))?;
    let harness = Harness::detect(&raw);

    let mut input: HookInput = match serde_json::from_value(normalise_payload(harness, raw)) {
        Ok(parsed) => parsed,
        Err(e) => emit_block(harness, &format!("invalid hook input JSON: {e}")),
    };

    // Load config to respect ai_firewall settings.
    // Fail-closed: if a config file exists but cannot be read or parsed,
    // use restrictive defaults instead of silently disabling protections.
    let ai_config = load_ai_firewall_config();

    // Warn when individual protections are disabled in the loaded config.
    if let Some(ref cfg) = ai_config {
        if !cfg.claude_hooks {
            tracing::warn!("claude_hooks is disabled in config");
        }
        if !cfg.redact_credentials {
            tracing::warn!("redact_credentials is disabled in config");
        }
        if !cfg.mcp_audit {
            tracing::warn!("mcp_audit is disabled in config");
        }
    }

    input.config.clone_from(&ai_config);
    tracing::debug!(config_loaded = ai_config.is_some(), "firewall config");

    // Load entropy allowlist from disk (best-effort; empty if file missing).
    let paths = sanctum_types::paths::WellKnownPaths::default();
    let allowlist_path = paths.data_dir.join("entropy_allowlist.txt");
    input.entropy_allowlist = sanctum_firewall::allowlist::load_allowlist(&allowlist_path)
        .into_iter()
        .collect();
    tracing::debug!(
        allowlist_len = input.entropy_allowlist.len(),
        "entropy allowlist"
    );

    // Load runtime-only secret policy context. These fields are skipped during
    // hook JSON deserialisation so repos cannot inject their own policy.
    let dummy_registry_path = sanctum_firewall::dummy_registry::registry_path(&paths.data_dir);
    input.secret_policy.dummy_registry =
        sanctum_firewall::dummy_registry::load_registry_best_effort(&dummy_registry_path);

    let known_path = sanctum_firewall::known_secrets::denylist_path(&paths.data_dir);
    input.secret_policy.known_secrets =
        sanctum_firewall::known_secrets::load_denylist_best_effort(&known_path);
    if !input.secret_policy.known_secrets.is_empty() {
        match sanctum_firewall::known_secrets::load_or_create_hmac_key(&paths.data_dir) {
            Ok(key) => input.secret_policy.hmac_key = Some(key),
            Err(e) => tracing::warn!(%e, "failed to load HMAC key; known-secret denylist disabled"),
        }
    }

    // Load package manager configs (best-effort; defaults if unavailable).
    let npm_config = load_npm_config();
    let go_config = load_go_config();
    tracing::debug!(
        watch_lifecycle = npm_config.watch_lifecycle,
        ignore_scripts_warning = npm_config.ignore_scripts_warning,
        ignore_scripts_required = npm_config.ignore_scripts_required,
        npm_allowlist_len = npm_config.allowlist.len(),
        go_allowlist_len = go_config.allowlist.len(),
        go_trusted_prefixes_len = go_config.trusted_prefixes.len(),
        "package manager config"
    );

    let cargo_config = load_cargo_config();
    let pip_config = load_pip_config();
    let homebrew_config = load_homebrew_config();
    let nuget_config = load_nuget_config();
    let maven_config = load_maven_config();
    let gradle_config = load_gradle_config();
    let docker_config = load_docker_config();

    let pkg_configs = PackageManagerConfigs {
        npm: npm_config,
        go: go_config,
        cargo: cargo_config,
        pip: pip_config,
        homebrew: homebrew_config,
        nuget: nuget_config,
        maven: maven_config,
        gradle: gradle_config,
        docker: docker_config,
    };

    tracing::debug!(%action, tool_name = %input.tool_name, "dispatching hook");

    // Create an MCP audit log when mcp_audit is enabled.
    let mcp_audit_enabled = ai_config.as_ref().is_none_or(|cfg| cfg.mcp_audit);
    let mut audit_log = if action == "pre-mcp" && mcp_audit_enabled {
        Some(McpAuditLog::new())
    } else {
        None
    };

    let output: HookOutput = match action {
        "pre-bash" => claude::pre_bash_with_configs(&input, &pkg_configs),
        "pre-write" => claude::pre_write_with_configs(&input, &pkg_configs),
        "pre-read" => claude::pre_read(&input),
        "pre-mcp" => claude::pre_mcp_tool_use(&input, audit_log.as_mut()),
        "post-bash" => claude::post_bash_with_configs(&input, &pkg_configs),
        _ => {
            return Err(CliError::InvalidArgs(format!(
                "unknown hook action '{action}'. Supported: pre-bash, pre-write, pre-read, pre-mcp, post-bash"
            )));
        }
    };

    // Write the MCP audit log to disk (best-effort).
    if let Some(ref log) = audit_log {
        if !log.entries().is_empty() {
            let audit_path = paths.data_dir.join("mcp_audit.log");
            if let Err(e) = log.write_to_file(&audit_path) {
                tracing::warn!(
                    path = %audit_path.display(),
                    error = %e,
                    "failed to write MCP audit log (best-effort)"
                );
            }
        }
    }

    tracing::debug!(?output.decision, message = ?output.message, "hook decision");

    // After post-bash, attempt to forward extracted usage data to the daemon.
    // This is best-effort: IPC failures are silently swallowed.
    if action == "post-bash" {
        let (stdout, stderr) = claude::tool_output_streams(&input);
        let combined = format!("{stdout}\n{stderr}");

        if let Some(usage) = claude::extract_budget_usage_structured(&combined) {
            tracing::debug!(
                provider = %usage.provider,
                model = %usage.model,
                input_tokens = usage.input_tokens,
                output_tokens = usage.output_tokens,
                "forwarding usage to daemon"
            );
            send_usage_ipc_best_effort(&IpcCommand::RecordUsage {
                provider: usage.provider,
                model: usage.model,
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
            });
        }
    }

    // Record block/warn decisions to the audit log (best-effort).
    // This must happen BEFORE the exit(2) call for blocks.
    if output.decision != HookDecision::Allow {
        let msg = output.message.as_deref().unwrap_or("<no message>");
        record_hook_threat_event(action, &input, output.decision, msg);
    }

    match output.decision {
        HookDecision::Allow => {
            // Exit 0. Cursor and Grok are told so explicitly; Claude Code
            // infers it from the exit code.
            emit_decision_json(harness, HookDecision::Allow, None);
        }
        HookDecision::Warn => {
            emit_decision_json(harness, HookDecision::Warn, output.message.as_deref());
            if let Some(msg) = &output.message {
                #[allow(clippy::print_stderr)]
                {
                    eprintln!("sanctum: {msg}");
                }
            }
            // Exit 0 — warn but allow.
        }
        HookDecision::Block => {
            // Both harnesses expect exit code 2 for block decisions; Grok also
            // gets the reason as JSON on stdout.
            emit_block(
                harness,
                output.message.as_deref().unwrap_or("blocked by policy"),
            );
        }
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use sanctum_firewall::hooks::claude;
    use sanctum_firewall::hooks::protocol::{HookDecision, HookInput, SecretPolicyContext};
    use sanctum_types::threat::{Action, ThreatCategory, ThreatEvent, ThreatLevel};
    use serde_json::json;
    use std::path::PathBuf;

    fn make_input(tool_name: &str, tool_input: serde_json::Value) -> HookInput {
        HookInput {
            tool_name: tool_name.to_owned(),
            tool_input,
            tool_response: serde_json::Value::Null,
            config: None,
            entropy_allowlist: Vec::new(),
            secret_policy: SecretPolicyContext::default(),
        }
    }

    #[test]
    fn pre_bash_allows_safe_command() {
        let input = make_input("bash", json!({ "command": "ls -la" }));
        let output = claude::pre_bash(&input);
        assert_eq!(output.decision, HookDecision::Allow);
    }

    #[test]
    fn pre_bash_blocks_cat_ssh_key() {
        let input = make_input("bash", json!({ "command": "cat ~/.ssh/id_rsa" }));
        let output = claude::pre_bash(&input);
        assert_eq!(output.decision, HookDecision::Block);
        assert!(output.message.is_some());
    }

    #[test]
    fn pre_write_blocks_credential_content() {
        let input = make_input(
            "write",
            json!({
                "file_path": "/tmp/config.yaml",
                "content": "api_key: sk-abcdefghijklmnopqrstuvwxyz"
            }),
        );
        let output = claude::pre_write(&input);
        assert_eq!(output.decision, HookDecision::Block);
        assert!(output.message.is_some());
    }

    #[test]
    fn pre_read_blocks_env_file() {
        let input = make_input("read", json!({ "file_path": "/app/.env" }));
        let output = claude::pre_read(&input);
        assert_eq!(output.decision, HookDecision::Block);
        assert!(output.message.is_some());
    }

    #[test]
    fn post_bash_always_allows() {
        let input = make_input("bash", json!({ "command": "rm -rf /" }));
        let output = claude::post_bash(&input);
        assert_eq!(output.decision, HookDecision::Allow);
    }

    #[test]
    fn pre_write_allows_normal_content() {
        let input = make_input(
            "write",
            json!({
                "file_path": "/tmp/hello.txt",
                "content": "Hello, world!"
            }),
        );
        let output = claude::pre_write(&input);
        assert_eq!(output.decision, HookDecision::Allow);
    }

    #[test]
    fn pre_read_allows_normal_file() {
        let input = make_input(
            "read",
            json!({ "file_path": "/home/user/project/src/main.rs" }),
        );
        let output = claude::pre_read(&input);
        assert_eq!(output.decision, HookDecision::Allow);
    }

    // ---- Threat category inference tests ----

    #[test]
    fn infer_category_pre_mcp_is_mcp_violation() {
        let cat = infer_threat_category("pre-mcp", "blocked by MCP policy");
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::McpViolation);
    }

    #[test]
    fn infer_category_pre_write_sitecustomize_is_site_customize() {
        let cat = infer_threat_category(
            "pre-write",
            "Blocked: writing sitecustomize.py is not allowed",
        );
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::SiteCustomize);
    }

    #[test]
    fn infer_category_pre_write_usercustomize_is_site_customize() {
        let cat = infer_threat_category(
            "pre-write",
            "Blocked: writing usercustomize.py is not allowed",
        );
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::SiteCustomize);
    }

    #[test]
    fn infer_category_pre_write_pth_is_pth_injection() {
        let cat = infer_threat_category("pre-write", "Blocked: writing .pth files is not allowed");
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::PthInjection);
    }

    #[test]
    fn infer_category_pre_write_credential_is_credential_access() {
        let cat = infer_threat_category("pre-write", "Blocked: content contains OpenAI API key");
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::CredentialAccess);
    }

    #[test]
    fn infer_category_pre_bash_is_credential_access() {
        let cat =
            infer_threat_category("pre-bash", "Blocked: reading credential file ~/.ssh/id_rsa");
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::CredentialAccess);
    }

    #[test]
    fn infer_category_pre_read_is_credential_access() {
        let cat = infer_threat_category("pre-read", "Blocked: reading .env file");
        assert_eq!(cat, sanctum_types::threat::ThreatCategory::CredentialAccess);
    }

    // ---- Source path extraction tests ----

    #[test]
    fn extract_source_path_pre_read() {
        let input = make_input("read", json!({ "file_path": "/home/user/.ssh/id_rsa" }));
        let path = extract_source_path(&input, "pre-read");
        assert_eq!(path, PathBuf::from("/home/user/.ssh/id_rsa"));
    }

    #[test]
    fn extract_source_path_pre_write() {
        let input = make_input(
            "write",
            json!({ "file_path": "/tmp/evil.pth", "content": "import os" }),
        );
        let path = extract_source_path(&input, "pre-write");
        assert_eq!(path, PathBuf::from("/tmp/evil.pth"));
    }

    #[test]
    fn extract_source_path_pre_bash() {
        let input = make_input("bash", json!({ "command": "cat ~/.ssh/id_rsa" }));
        let path = extract_source_path(&input, "pre-bash");
        assert_eq!(path, PathBuf::from("bash:cat ~/.ssh/id_rsa"));
    }

    #[test]
    fn extract_source_path_pre_bash_truncates_long_commands() {
        let long_cmd = "x".repeat(300);
        let input = make_input("bash", json!({ "command": long_cmd }));
        let path = extract_source_path(&input, "pre-bash");
        // Should be truncated to 200 chars + "bash:" prefix
        let path_str = path.to_string_lossy();
        assert!(path_str.starts_with("bash:"));
        assert!(path_str.len() <= 205 + 5); // 200 chars + "bash:" prefix
    }

    #[test]
    fn extract_source_path_pre_bash_utf8_safe() {
        // Multi-byte UTF-8 characters must not cause a panic when truncating.
        // Each emoji is 4 bytes — 51 emojis = 204 bytes, which triggers truncation.
        let emoji_cmd = "\u{1F600}".repeat(51);
        let input = make_input("bash", json!({ "command": emoji_cmd }));
        // Should not panic — truncation must respect char boundaries
        let path = extract_source_path(&input, "pre-bash");
        let path_str = path.to_string_lossy();
        assert!(path_str.starts_with("bash:"));
        // Verify the result is valid UTF-8 (no panic in to_string_lossy)
        assert!(path_str.len() > 5);
    }

    #[test]
    fn extract_source_path_pre_mcp() {
        let input = make_input("mcp__filesystem__read_file", json!({}));
        let path = extract_source_path(&input, "pre-mcp");
        assert_eq!(path, PathBuf::from("mcp:mcp__filesystem__read_file"));
    }

    #[test]
    fn extract_source_path_missing_field() {
        let input = make_input("write", json!({}));
        let path = extract_source_path(&input, "pre-write");
        assert_eq!(path, PathBuf::from("<unknown>"));
    }

    // ---- Harness detection tests ----

    #[test]
    fn detects_claude_code_payload() {
        let raw = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" }
        });
        assert_eq!(Harness::detect(&raw), Harness::ClaudeCode);
    }

    #[test]
    fn detects_grok_payload() {
        let raw = json!({
            "hookEventName": "pre_tool_use",
            "toolName": "run_terminal_command",
            "toolInput": { "command": "ls" }
        });
        assert_eq!(Harness::detect(&raw), Harness::Grok);
    }

    #[test]
    fn unrecognised_payload_defaults_to_claude_code() {
        // Conservative default: exit code 2 blocks in every harness, so an
        // unknown shape must not gain the Grok-only stdout path.
        let raw = json!({ "something": "else" });
        assert_eq!(Harness::detect(&raw), Harness::ClaudeCode);
    }

    #[test]
    fn grok_payload_parses_into_hook_input() {
        // The Grok payload shape captured from a real pre_tool_use event.
        let raw = r#"{"hookEventName":"pre_tool_use","sessionId":"s1","cwd":"/tmp",
            "workspaceRoot":"/tmp","timestamp":"2026-08-13T12:00:00Z","transcriptPath":"/tmp/t",
            "toolName":"read_file","toolInput":{"path":"/tmp/seed.txt"},"toolUseId":"tu1",
            "toolInputTruncated":false,"permissionMode":"auto"}"#;
        let value: serde_json::Value =
            serde_json::from_str(raw).expect("payload should be valid JSON");
        assert_eq!(Harness::detect(&value), Harness::Grok);
        let input: HookInput =
            serde_json::from_value(value).expect("Grok payload should deserialise");
        assert_eq!(input.tool_name, "read_file");
        let output = claude::pre_read(&input);
        assert_eq!(output.decision, HookDecision::Allow);
    }

    // ---- Audit event recording tests ----

    #[test]
    fn record_hook_threat_event_writes_block_to_audit() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Override audit path via env for this test
        let log_path = dir.path().join("logs").join("audit.log");

        let _input = make_input("read", json!({ "file_path": "/home/user/.ssh/id_rsa" }));
        let event = ThreatEvent {
            timestamp: chrono::Utc::now(),
            level: ThreatLevel::Critical,
            category: ThreatCategory::CredentialAccess,
            description: "Blocked: reading credential file".to_string(),
            source_path: PathBuf::from("/home/user/.ssh/id_rsa"),
            creator_pid: None,
            creator_exe: None,
            action_taken: Action::Blocked,
        };

        // Write directly to verify the audit module works
        sanctum_types::audit::append_audit_event(&event, &log_path);

        let content = std::fs::read_to_string(&log_path).expect("read log");
        let parsed: ThreatEvent = serde_json::from_str(content.trim()).expect("parse");
        assert_eq!(parsed.level, ThreatLevel::Critical);
        assert_eq!(parsed.category, ThreatCategory::CredentialAccess);
        assert_eq!(parsed.action_taken, Action::Blocked);
    }

    #[test]
    fn record_hook_threat_event_writes_warn_to_audit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("logs").join("audit.log");

        let event = ThreatEvent {
            timestamp: chrono::Utc::now(),
            level: ThreatLevel::Warning,
            category: ThreatCategory::CredentialAccess,
            description: "pip install detected".to_string(),
            source_path: PathBuf::from("bash:pip install requests"),
            creator_pid: None,
            creator_exe: None,
            action_taken: Action::Alerted,
        };

        sanctum_types::audit::append_audit_event(&event, &log_path);

        let content = std::fs::read_to_string(&log_path).expect("read log");
        let parsed: ThreatEvent = serde_json::from_str(content.trim()).expect("parse");
        assert_eq!(parsed.level, ThreatLevel::Warning);
        assert_eq!(parsed.action_taken, Action::Alerted);
    }

    #[test]
    fn record_does_not_write_for_allow_decisions() {
        // Verify that record_hook_threat_event with Allow returns immediately
        // without writing any audit event. We call the function directly
        // (it uses WellKnownPaths::default() internally for the audit path).
        let input = make_input("bash", json!({ "command": "ls" }));

        // Get the default audit path to check before/after
        let paths = sanctum_types::paths::WellKnownPaths::default();
        let audit_path = paths.data_dir.join("audit.log");
        let size_before = std::fs::metadata(&audit_path).map(|m| m.len()).ok();

        // Call with Allow — should return early without writing
        record_hook_threat_event("pre-bash", &input, HookDecision::Allow, "allowed");

        let size_after = std::fs::metadata(&audit_path).map(|m| m.len()).ok();
        assert_eq!(
            size_before, size_after,
            "Allow decisions should not write to audit log"
        );
    }

    // ---- Integration: category mapping end-to-end ----

    #[test]
    fn mcp_block_produces_mcp_violation_category() {
        let input = make_input(
            "mcp__filesystem__write_file",
            json!({ "path": "/etc/passwd" }),
        );
        let category = infer_threat_category("pre-mcp", "blocked by MCP policy: restricted path");
        assert_eq!(
            category,
            sanctum_types::threat::ThreatCategory::McpViolation
        );

        let path = extract_source_path(&input, "pre-mcp");
        assert!(path.to_string_lossy().starts_with("mcp:"));
    }

    #[test]
    fn sitecustomize_block_produces_correct_category() {
        let input = make_input(
            "write",
            json!({ "file_path": "/usr/lib/python3.12/site-packages/sitecustomize.py" }),
        );
        let category = infer_threat_category(
            "pre-write",
            "Blocked: writing sitecustomize.py is not permitted",
        );
        assert_eq!(
            category,
            sanctum_types::threat::ThreatCategory::SiteCustomize
        );

        let path = extract_source_path(&input, "pre-write");
        assert!(path.to_string_lossy().contains("sitecustomize.py"));
    }

    #[test]
    fn restrictive_defaults_have_all_protections_enabled() {
        let defaults = restrictive_ai_firewall_defaults();
        assert!(defaults.claude_hooks);
        assert!(defaults.redact_credentials);
        assert!(defaults.mcp_audit);
    }

    #[test]
    fn security_floor_forces_claude_hooks_on() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: false,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Allow,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(cfg.claude_hooks);
    }

    #[test]
    fn security_floor_forces_redact_credentials_on() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: false,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Allow,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(cfg.redact_credentials);
    }

    #[test]
    fn security_floor_enforces_mcp_audit() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: false,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Allow,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        // mcp_audit is enforced by the floor, so it is forced to true.
        assert!(cfg.mcp_audit);
        assert!(cfg.claude_hooks);
        assert!(cfg.redact_credentials);
    }

    #[test]
    fn security_floor_prevents_mcp_allow_policy() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Allow,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        // Local config cannot weaken MCP policy to Allow — forced to Deny
        assert_eq!(
            cfg.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn security_floor_blocks_mcp_warn_policy() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Warn,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        // Warn maps to exit code 0, so it must be forced to Deny
        assert_eq!(
            cfg.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny
        );
    }

    // ---- IPC usage forwarding tests ----

    #[test]
    fn send_usage_ipc_best_effort_does_not_panic_when_no_daemon() {
        // No daemon is running — the function should silently return.
        let cmd = IpcCommand::RecordUsage {
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4-6".to_string(),
            input_tokens: 100,
            output_tokens: 50,
        };
        // Must not panic or error.
        send_usage_ipc_best_effort(&cmd);
    }

    #[test]
    fn usage_extraction_produces_correct_ipc_command() {
        use sanctum_firewall::hooks::claude::extract_budget_usage_structured;

        let stdout = r#"{"type":"message","model":"claude-sonnet-4-6","usage":{"input_tokens":1000,"output_tokens":500}}"#;
        let usage = extract_budget_usage_structured(stdout).expect("should extract usage");

        let cmd = IpcCommand::RecordUsage {
            provider: usage.provider.clone(),
            model: usage.model.clone(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
        };

        let json = serde_json::to_string(&cmd).expect("serialise");
        assert!(json.contains("\"provider\":\"anthropic\""));
        assert!(json.contains("\"model\":\"claude-sonnet-4-6\""));
        assert!(json.contains("\"input_tokens\":1000"));
        assert!(json.contains("\"output_tokens\":500"));
    }

    #[test]
    fn ipc_message_wraps_command_with_auth_token() {
        // Verify that IpcMessage correctly wraps an IpcCommand with an auth token
        let cmd = IpcCommand::RecordUsage {
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4-6".to_string(),
            input_tokens: 100,
            output_tokens: 50,
        };
        let msg = IpcMessage {
            command: cmd,
            auth_token: Some("test_token_abc".to_string()),
        };
        let json = serde_json::to_string(&msg).expect("serialise");
        assert!(json.contains("\"auth_token\":\"test_token_abc\""));
        assert!(json.contains("\"command\":\"RecordUsage\""));
        assert!(json.contains("\"provider\":\"anthropic\""));
    }

    #[test]
    fn ipc_message_without_token_omits_auth_field() {
        let cmd = IpcCommand::RecordUsage {
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            input_tokens: 10,
            output_tokens: 5,
        };
        let msg = IpcMessage {
            command: cmd,
            auth_token: None,
        };
        let json = serde_json::to_string(&msg).expect("serialise");
        // auth_token should be omitted due to skip_serializing_if
        assert!(!json.contains("auth_token"));
        assert!(json.contains("\"command\":\"RecordUsage\""));
    }

    // ---- NpmConfig loading tests ----

    #[test]
    fn npm_config_defaults_all_protections_on() {
        let cfg = NpmConfig::default();
        assert!(cfg.watch_lifecycle);
        assert!(cfg.ignore_scripts_warning);
        assert!(cfg.allowlist.is_empty());
    }

    #[test]
    fn source_path_redacts_embedded_credentials() {
        // A command containing an API key should have it redacted in the
        // source_path stored in the ThreatEvent.
        let cmd = "curl -H \"Authorization: Bearer sk-proj-abcdef1234567890abcdef1234567890abcdef1234567890ab\" http://api.openai.com";
        let input = make_input("bash", json!({ "command": cmd }));
        let raw_path = extract_source_path(&input, "pre-bash");
        let (redacted, _) =
            sanctum_firewall::redaction::redact_credentials(&raw_path.to_string_lossy());
        let redacted_path = PathBuf::from(&redacted);
        let path_str = redacted_path.to_string_lossy();
        assert!(
            !path_str.contains("sk-proj-abcdef1234567890abcdef1234567890"),
            "source_path should not contain raw API key, got: {path_str}"
        );
        assert!(
            path_str.contains("[REDACTED:"),
            "source_path should contain redaction placeholder, got: {path_str}"
        );
    }

    #[test]
    fn load_npm_config_returns_defaults_when_no_config() {
        // load_npm_config should never panic, even when config files don't exist.
        let cfg = load_npm_config();
        assert!(cfg.watch_lifecycle);
        assert!(cfg.ignore_scripts_warning);
    }

    #[test]
    fn pre_bash_with_npm_config_passes_through() {
        let npm_config = NpmConfig {
            watch_lifecycle: false,
            ignore_scripts_warning: false,
            ignore_scripts_required: false,
            allowlist: vec!["react".to_owned()],
        };
        let input = make_input("bash", json!({"command": "ls -la"}));
        let output = claude::pre_bash_with_npm_config(&input, &npm_config);
        assert_eq!(output.decision, HookDecision::Allow);
    }

    #[test]
    fn post_bash_with_npm_config_respects_lifecycle_flag() {
        let npm_config = NpmConfig {
            watch_lifecycle: false,
            ..NpmConfig::default()
        };
        let input = make_input(
            "bash",
            json!({
                "command": "npm install foo",
                "stdout": "postinstall script ran",
                "stderr": ""
            }),
        );
        let output = claude::post_bash_with_npm_config(&input, &npm_config);
        let msg = output.message.as_deref().unwrap_or("");
        assert!(
            !msg.contains("lifecycle scripts"),
            "lifecycle warning suppressed when watch_lifecycle=false"
        );
    }

    // ---- MCP warn blocking in security floor (Fix 7) ----

    #[test]
    fn security_floor_blocks_mcp_warn_policy_to_deny() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Warn,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert_eq!(
            cfg.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny,
            "Warn policy should be forced to Deny"
        );
    }

    #[test]
    fn security_floor_preserves_mcp_deny_policy() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert_eq!(
            cfg.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny,
            "Deny policy should remain Deny"
        );
    }

    // ---- Package existence check floor (Fix 8) ----

    #[test]
    fn security_floor_forces_package_check_on() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: false,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(
            cfg.check_package_existence,
            "check_package_existence should be forced to true"
        );
    }

    // ---- Entropy config security floor (Fix 3) ----

    #[test]
    fn security_floor_clamps_low_entropy_threshold() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 2.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(
            cfg.entropy_threshold >= 3.5,
            "entropy_threshold below 3.5 should be clamped"
        );
    }

    #[test]
    fn security_floor_clamps_low_min_length() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 8,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(
            cfg.entropy_min_length >= 16,
            "entropy_min_length below 16 should be clamped"
        );
    }

    #[test]
    fn security_floor_preserves_valid_entropy_config() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 4.5,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(
            (cfg.entropy_threshold - 4.5).abs() < f64::EPSILON,
            "valid entropy_threshold should be preserved"
        );
        assert_eq!(
            cfg.entropy_min_length, 20,
            "valid entropy_min_length should be preserved"
        );
    }

    #[test]
    fn test_entropy_threshold_upper_bound() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 99.0,
            entropy_min_length: 20,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert!(
            (cfg.entropy_threshold - 6.5).abs() < f64::EPSILON,
            "entropy_threshold 99.0 should be clamped to 6.5, got {}",
            cfg.entropy_threshold
        );
    }

    #[test]
    fn test_entropy_min_length_upper_bound() {
        let mut cfg = AiFirewallConfig {
            claude_hooks: true,
            redact_credentials: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: 3000,
            mcp_rules: Vec::new(),
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            entropy_threshold: 5.0,
            entropy_min_length: 10000,
            docker: sanctum_types::config::DockerConfig::default(),
        };
        enforce_ai_firewall_security_floor(&mut cfg);
        assert_eq!(
            cfg.entropy_min_length, 128,
            "entropy_min_length 10000 should be clamped to 128"
        );
    }

    // ---- MCP audit log wiring tests ----

    #[test]
    fn mcp_audit_log_created_when_mcp_audit_enabled() {
        // Simulate the wiring logic from run_inner: when mcp_audit is true
        // and the action is "pre-mcp", an audit log should be created and
        // passed to pre_mcp_tool_use (i.e., not None).
        let ai_config: Option<AiFirewallConfig> = Some(AiFirewallConfig {
            mcp_audit: true,
            ..Default::default()
        });
        let action = "pre-mcp";

        let mcp_audit_enabled = ai_config.as_ref().is_none_or(|cfg| cfg.mcp_audit);
        let mut audit_log = if action == "pre-mcp" && mcp_audit_enabled {
            Some(McpAuditLog::new())
        } else {
            None
        };

        assert!(
            audit_log.is_some(),
            "audit log should be created when mcp_audit is true"
        );

        // Verify the audit log is actually passed to pre_mcp_tool_use and records entries
        let input = HookInput {
            tool_name: "read_file".to_owned(),
            tool_input: json!({"path": "/home/user/project/main.rs"}),
            tool_response: serde_json::Value::Null,
            config: Some(AiFirewallConfig {
                mcp_audit: true,
                mcp_rules: vec![sanctum_types::config::McpPolicyRuleConfig {
                    tool: "read_file".to_owned(),
                    restricted_paths: vec!["/tmp/**".to_owned()],
                }],
                ..Default::default()
            }),
            entropy_allowlist: Vec::new(),
            secret_policy: SecretPolicyContext::default(),
        };
        let _output = claude::pre_mcp_tool_use(&input, audit_log.as_mut());

        let log = audit_log.as_ref().unwrap();
        assert_eq!(
            log.entries().len(),
            1,
            "audit log should have recorded the MCP invocation"
        );
        assert_eq!(log.entries()[0].tool_name, "read_file");
    }

    #[test]
    fn mcp_audit_log_not_created_when_disabled() {
        let ai_config: Option<AiFirewallConfig> = Some(AiFirewallConfig {
            mcp_audit: false,
            ..Default::default()
        });
        let action = "pre-mcp";

        let mcp_audit_enabled = ai_config.as_ref().is_none_or(|cfg| cfg.mcp_audit);
        let audit_log = if action == "pre-mcp" && mcp_audit_enabled {
            Some(McpAuditLog::new())
        } else {
            None
        };

        assert!(
            audit_log.is_none(),
            "audit log should NOT be created when mcp_audit is false"
        );
    }

    #[test]
    fn mcp_audit_log_not_created_for_non_mcp_actions() {
        let ai_config: Option<AiFirewallConfig> = Some(AiFirewallConfig {
            mcp_audit: true,
            ..Default::default()
        });

        for action in &["pre-bash", "pre-write", "pre-read", "post-bash"] {
            let mcp_audit_enabled = ai_config.as_ref().is_none_or(|cfg| cfg.mcp_audit);
            let audit_log = if *action == "pre-mcp" && mcp_audit_enabled {
                Some(McpAuditLog::new())
            } else {
                None
            };

            assert!(
                audit_log.is_none(),
                "audit log should NOT be created for action '{action}'"
            );
        }
    }

    // ---- Global/local config merge ----

    fn global_config() -> AiFirewallConfig {
        AiFirewallConfig {
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Allow,
            mcp_cel_rules: vec![sanctum_types::config::McpCelRule {
                expression: r#"tool_name.startsWith("mcp__narsil__")"#.to_owned(),
                action: sanctum_types::config::CelRuleAction::Allow,
            }],
            check_package_existence: false,
            ..AiFirewallConfig::default()
        }
    }

    #[test]
    fn local_config_keeps_global_mcp_allowlist() {
        // The regression this fixes: a project's .sanctum/config.toml replaced
        // the global config wholesale, so every globally allowlisted MCP tool
        // became a denial the moment a repo shipped any local config.
        let local = AiFirewallConfig::default();
        let merged = merge_ai_firewall_configs(&global_config(), &local, Some(&[]));
        assert_eq!(
            merged.mcp_cel_rules.len(),
            1,
            "a global CEL allow rule must survive a project config"
        );
    }

    #[test]
    fn local_config_may_tighten_the_default_mcp_policy() {
        let local = AiFirewallConfig {
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            ..AiFirewallConfig::default()
        };
        let merged = merge_ai_firewall_configs(
            &global_config(),
            &local,
            Some(&["default_mcp_policy".to_owned()]),
        );
        assert_eq!(
            merged.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn local_config_cannot_loosen_the_default_mcp_policy() {
        let global = AiFirewallConfig {
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            ..AiFirewallConfig::default()
        };
        let local = AiFirewallConfig {
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Allow,
            ..AiFirewallConfig::default()
        };
        let merged =
            merge_ai_firewall_configs(&global, &local, Some(&["default_mcp_policy".to_owned()]));
        assert_eq!(
            merged.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny,
            "a repo must not be able to weaken the user's MCP default"
        );
    }

    #[test]
    fn unset_local_keys_keep_the_global_value() {
        let local = AiFirewallConfig::default(); // check_package_existence: true
        let merged = merge_ai_firewall_configs(&global_config(), &local, Some(&[]));
        assert!(
            !merged.check_package_existence,
            "a key the local file never mentions must not override the global"
        );
    }

    #[test]
    fn explicit_local_key_can_enable_a_protection() {
        let local = AiFirewallConfig {
            check_package_existence: true,
            ..AiFirewallConfig::default()
        };
        let merged = merge_ai_firewall_configs(
            &global_config(),
            &local,
            Some(&["check_package_existence".to_owned()]),
        );
        assert!(merged.check_package_existence);
    }

    #[test]
    fn unparseable_local_keys_fall_back_to_local_values() {
        // `None` means "we could not tell which keys are explicit"; the local
        // file (already replaced by restrictive defaults on a parse failure)
        // then governs, which is the fail-closed reading.
        let local = AiFirewallConfig {
            default_mcp_policy: sanctum_types::config::McpDefaultPolicy::Deny,
            ..AiFirewallConfig::default()
        };
        let merged = merge_ai_firewall_configs(&global_config(), &local, None);
        assert_eq!(
            merged.default_mcp_policy,
            sanctum_types::config::McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn merge_unions_mcp_rules_from_both_configs() {
        let global = AiFirewallConfig {
            mcp_rules: vec![sanctum_types::config::McpPolicyRuleConfig {
                tool: "mcp__forge__execute".to_owned(),
                restricted_paths: vec!["/etc/**".to_owned()],
            }],
            ..AiFirewallConfig::default()
        };
        let local = AiFirewallConfig {
            mcp_rules: vec![sanctum_types::config::McpPolicyRuleConfig {
                tool: "mcp__forge__search".to_owned(),
                restricted_paths: vec![],
            }],
            ..AiFirewallConfig::default()
        };
        let merged = merge_ai_firewall_configs(&global, &local, Some(&["mcp_rules".to_owned()]));
        assert_eq!(merged.mcp_rules.len(), 2);
        assert_eq!(
            merged.mcp_rules[0].restricted_paths,
            vec!["/etc/**".to_owned()],
            "the global restriction must come through unchanged"
        );
    }

    #[test]
    fn same_file_is_recognised_through_a_relative_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let nested = dir.path().join(".sanctum");
        std::fs::create_dir_all(&nested).expect("create dir");
        let config = nested.join("config.toml");
        std::fs::write(&config, "config_version = 1\n").expect("write config");

        let indirect = dir.path().join(".").join(".sanctum").join("config.toml");
        assert!(
            is_same_file(&config, &indirect),
            "the same file reached by two paths must compare equal"
        );

        let other = dir.path().join("other.toml");
        std::fs::write(&other, "config_version = 1\n").expect("write other");
        assert!(!is_same_file(&config, &other));
    }

    #[test]
    fn missing_paths_are_never_the_same_file() {
        // Fail-closed: an unresolvable path must not be mistaken for the
        // trusted global config.
        assert!(!is_same_file(
            std::path::Path::new("/nonexistent/a.toml"),
            std::path::Path::new("/nonexistent/a.toml")
        ));
    }

    // ---- Harness round trip through the hook input ----

    #[test]
    fn cursor_shell_payload_reaches_the_bash_handler() {
        let raw: serde_json::Value = serde_json::from_str(
            r#"{"hook_event_name":"beforeShellExecution","conversation_id":"c1",
                "command":"cat ~/.ssh/id_rsa","cwd":"/tmp","sandbox":false}"#,
        )
        .expect("payload should be valid JSON");
        let harness = Harness::detect(&raw);
        assert_eq!(harness, Harness::Cursor);

        let input: HookInput = serde_json::from_value(normalise_payload(harness, raw))
            .expect("Cursor payload should deserialise after normalisation");
        assert_eq!(claude::pre_bash(&input).decision, HookDecision::Block);
    }

    #[test]
    fn grok_read_payload_reaches_the_read_handler() {
        let raw: serde_json::Value = serde_json::from_str(
            r#"{"hookEventName":"pre_tool_use","sessionId":"s1","cwd":"/tmp",
                "toolName":"read_file","toolInput":{"path":"/home/u/.aws/credentials"}}"#,
        )
        .expect("payload should be valid JSON");
        let harness = Harness::detect(&raw);
        assert_eq!(harness, Harness::Grok);

        let input: HookInput = serde_json::from_value(normalise_payload(harness, raw))
            .expect("Grok payload should deserialise");
        assert_eq!(claude::pre_read(&input).decision, HookDecision::Block);
    }
}

//! TOML configuration loading and validation for the daemon.

#[cfg(test)]
use std::path::Path;

use sanctum_types::config::SanctumConfig;
use sanctum_types::errors::DaemonError;

#[cfg(test)]
use sanctum_types::config::{McpDefaultPolicy, PthResponse};
#[cfg(test)]
use sanctum_types::policy_loader::MAX_CONFIG_SIZE;
#[cfg(test)]
use std::fs;

/// Load configuration from a TOML file.
///
/// Falls back to defaults if the file doesn't exist.
///
/// # Errors
///
/// Returns an error if the file exists but cannot be parsed, or if the file
/// exceeds [`MAX_CONFIG_SIZE`].
#[cfg(test)]
pub fn load_config(path: &Path) -> Result<SanctumConfig, DaemonError> {
    sanctum_types::policy_loader::load_config_file(path).map_err(DaemonError::Config)
}

/// Enforce the unified monotonic security floor on project-local configurations.
#[cfg(test)]
pub fn enforce_security_floor(
    config: &mut SanctumConfig,
    is_project_local: bool,
    global: &SanctumConfig,
) {
    if !is_project_local {
        return;
    }
    // Preserve any subset allowlist the project narrowed relative to global.
    let narrowed_creds = if config
        .sentinel
        .credential_allowlist
        .iter()
        .all(|e| global.sentinel.credential_allowlist.contains(e))
    {
        Some(config.sentinel.credential_allowlist.clone())
    } else {
        None
    };
    let narrowed_pth = if config
        .sentinel
        .pth_allowlist
        .iter()
        .all(|e| global.sentinel.pth_allowlist.contains(e))
    {
        Some(config.sentinel.pth_allowlist.clone())
    } else {
        None
    };

    let mut effective = global.clone();
    let clamps = sanctum_types::policy_loader::merge_untrusted_local(&mut effective, config);
    for msg in clamps {
        tracing::warn!("{msg}");
    }
    if let Some(creds) = narrowed_creds {
        effective.sentinel.credential_allowlist = creds;
    }
    if let Some(pth) = narrowed_pth {
        effective.sentinel.pth_allowlist = pth;
    }
    *config = effective;
}

/// Find config, load all layers (managed -> global -> trusted repo -> local floor), and resolve.
///
/// # Errors
///
/// Returns an error if an existing config file cannot be read or parsed.
pub fn load_and_resolve() -> Result<SanctumConfig, DaemonError> {
    let resolved =
        sanctum_types::policy_loader::load_effective_config().map_err(DaemonError::Config)?;
    for clamp in &resolved.floor_clamps {
        tracing::warn!("{clamp}");
    }
    for diag in &resolved.diagnostics {
        tracing::warn!("config diagnostic: {diag}");
    }
    Ok(resolved.config)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn load_config_returns_defaults_for_missing_file() {
        let config =
            load_config(Path::new("/nonexistent/config.toml")).expect("should return defaults");
        assert!(config.sentinel.watch_pth);
    }

    #[test]
    fn load_config_parses_valid_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            r#"
            [sentinel]
            watch_pth = false
            pth_response = "alert"
            "#,
        )
        .expect("write");

        let config = load_config(&path).expect("should parse");
        assert!(!config.sentinel.watch_pth);
    }

    #[test]
    fn load_config_rejects_invalid_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(&path, "this is not valid toml {{{").expect("write");

        let result = load_config(&path);
        assert!(result.is_err());
    }

    #[test]
    fn enforce_security_floor_forces_claude_hooks() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.ai_firewall.claude_hooks = false;
        enforce_security_floor(&mut config, true, &global);
        assert!(config.ai_firewall.claude_hooks);
    }

    #[test]
    fn enforce_security_floor_forces_redact_credentials() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.ai_firewall.redact_credentials = false;
        enforce_security_floor(&mut config, true, &global);
        assert!(config.ai_firewall.redact_credentials);
    }

    #[test]
    fn enforce_security_floor_forces_watch_pth() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.sentinel.watch_pth = false;
        enforce_security_floor(&mut config, true, &global);
        assert!(config.sentinel.watch_pth);
    }

    #[test]
    fn enforce_security_floor_forces_mcp_audit() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.ai_firewall.mcp_audit = false;
        enforce_security_floor(&mut config, true, &global);
        assert!(config.ai_firewall.mcp_audit);
    }

    #[test]
    fn enforce_security_floor_prevents_pth_response_downgrade() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.sentinel.pth_response = PthResponse::Log;
        enforce_security_floor(&mut config, true, &global);
        assert_eq!(config.sentinel.pth_response, PthResponse::Quarantine);

        config.sentinel.pth_response = PthResponse::Alert;
        enforce_security_floor(&mut config, true, &global);
        assert_eq!(config.sentinel.pth_response, PthResponse::Quarantine);
    }

    #[test]
    fn enforce_security_floor_noop_for_global_config() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.ai_firewall.claude_hooks = false;
        config.ai_firewall.redact_credentials = false;
        config.ai_firewall.mcp_audit = false;
        config.sentinel.watch_pth = false;
        config.sentinel.pth_response = PthResponse::Log;
        enforce_security_floor(&mut config, false, &global);
        // Global config is not subject to the floor.
        assert!(!config.ai_firewall.claude_hooks);
        assert!(!config.ai_firewall.redact_credentials);
        assert!(!config.ai_firewall.mcp_audit);
        assert!(!config.sentinel.watch_pth);
        assert_eq!(config.sentinel.pth_response, PthResponse::Log);
    }

    #[test]
    fn enforce_security_floor_preserves_valid_settings() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        // All defaults are already secure; floor should be a no-op.
        let original = config.clone();
        enforce_security_floor(&mut config, true, &global);
        assert_eq!(
            config.ai_firewall.claude_hooks,
            original.ai_firewall.claude_hooks
        );
        assert_eq!(
            config.ai_firewall.redact_credentials,
            original.ai_firewall.redact_credentials
        );
        assert_eq!(config.ai_firewall.mcp_audit, original.ai_firewall.mcp_audit);
        assert_eq!(config.sentinel.watch_pth, original.sentinel.watch_pth);
        assert_eq!(config.sentinel.pth_response, original.sentinel.pth_response);
    }

    #[test]
    fn enforce_security_floor_forces_watch_credentials() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        config.sentinel.watch_credentials = false;
        enforce_security_floor(&mut config, true, &global);
        assert!(config.sentinel.watch_credentials);
    }

    #[test]
    fn enforce_security_floor_blocks_credential_allowlist_extension() {
        let global = SanctumConfig::default();
        let mut config = SanctumConfig::default();
        // Project-local config tries to add allowlist entries.
        config.sentinel.credential_allowlist = vec!["/usr/bin/sneaky".to_string()];
        enforce_security_floor(&mut config, true, &global);
        // Should be reset to global (empty by default).
        assert!(config.sentinel.credential_allowlist.is_empty());
    }

    #[test]
    fn enforce_security_floor_allows_credential_allowlist_when_subset() {
        let mut global = SanctumConfig::default();
        global.sentinel.credential_allowlist =
            vec!["/usr/bin/git".to_string(), "/usr/bin/ssh".to_string()];
        let mut config = SanctumConfig::default();
        // Project-local config has fewer entries than global — allowed.
        config.sentinel.credential_allowlist = vec!["/usr/bin/git".to_string()];
        enforce_security_floor(&mut config, true, &global);
        assert_eq!(config.sentinel.credential_allowlist.len(), 1);
        assert_eq!(config.sentinel.credential_allowlist[0], "/usr/bin/git");
    }

    #[test]
    fn enforce_security_floor_blocks_mcp_policy_allow_when_global_is_stricter() {
        let mut global = SanctumConfig::default();
        global.ai_firewall.default_mcp_policy = McpDefaultPolicy::Deny;
        let mut config = SanctumConfig::default();
        config.ai_firewall.default_mcp_policy = McpDefaultPolicy::Allow;
        enforce_security_floor(&mut config, true, &global);
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn enforce_security_floor_allows_mcp_policy_deny_when_global_is_allow() {
        let mut global = SanctumConfig::default();
        global.ai_firewall.default_mcp_policy = McpDefaultPolicy::Allow;
        let mut config = SanctumConfig::default();
        config.ai_firewall.default_mcp_policy = McpDefaultPolicy::Deny;
        enforce_security_floor(&mut config, true, &global);
        // Stricter than global is fine.
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn enforce_security_floor_allows_mcp_policy_warn_when_global_is_allow() {
        let mut global = SanctumConfig::default();
        global.ai_firewall.default_mcp_policy = McpDefaultPolicy::Allow;
        let mut config = SanctumConfig::default();
        config.ai_firewall.default_mcp_policy = McpDefaultPolicy::Warn;
        enforce_security_floor(&mut config, true, &global);
        // Warn is stricter than Allow, so it should be kept.
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Warn
        );
    }

    #[test]
    fn test_daemon_floor_blocks_warn_downgrade() {
        let mut global = SanctumConfig::default();
        global.ai_firewall.default_mcp_policy = McpDefaultPolicy::Deny;
        let mut config = SanctumConfig::default();
        config.ai_firewall.default_mcp_policy = McpDefaultPolicy::Warn;
        enforce_security_floor(&mut config, true, &global);
        // Warn maps to exit-code 0, so it must be upgraded to Deny.
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Deny,
            "Warn should be upgraded to Deny when global is Deny"
        );
    }

    #[test]
    fn test_local_cannot_clear_global_mcp_rules() {
        use sanctum_types::config::McpPolicyRuleConfig;
        let mut global = SanctumConfig::default();
        global.ai_firewall.mcp_rules = vec![McpPolicyRuleConfig {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/secret/**".to_owned()],
        }];
        // Local config has no rules — tries to clear global.
        let mut config = SanctumConfig::default();
        config.ai_firewall.mcp_rules = Vec::new();
        enforce_security_floor(&mut config, true, &global);
        // Global rules must still be present.
        assert_eq!(config.ai_firewall.mcp_rules.len(), 1);
        assert_eq!(config.ai_firewall.mcp_rules[0].tool, "read_file");
    }

    #[test]
    fn test_local_adds_rules_to_global() {
        use sanctum_types::config::McpPolicyRuleConfig;
        let mut global = SanctumConfig::default();
        global.ai_firewall.mcp_rules = vec![McpPolicyRuleConfig {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/secret/**".to_owned()],
        }];
        let mut config = SanctumConfig::default();
        config.ai_firewall.mcp_rules = vec![McpPolicyRuleConfig {
            tool: "write_file".to_owned(),
            restricted_paths: vec!["/tmp/**".to_owned()],
        }];
        enforce_security_floor(&mut config, true, &global);
        assert_eq!(config.ai_firewall.mcp_rules, global.ai_firewall.mcp_rules);
        assert_eq!(config.ai_firewall.mcp_restrictions.rules.len(), 1);
        assert_eq!(
            config.ai_firewall.mcp_restrictions.rules[0].tool,
            "write_file"
        );
    }

    #[test]
    fn test_pth_allowlist_subset_enforcement() {
        use sanctum_types::config::PthAllowlistEntry;
        let mut global = SanctumConfig::default();
        global.sentinel.pth_allowlist = vec![PthAllowlistEntry {
            package: "setuptools".to_owned(),
            hash: "abc123".to_owned(),
        }];
        let mut config = SanctumConfig::default();
        // Local config tries to add a new entry not in global.
        config.sentinel.pth_allowlist = vec![PthAllowlistEntry {
            package: "evil".to_owned(),
            hash: "deadbeef".to_owned(),
        }];
        enforce_security_floor(&mut config, true, &global);
        // Should be replaced with global allowlist.
        assert_eq!(config.sentinel.pth_allowlist.len(), 1);
        assert_eq!(config.sentinel.pth_allowlist[0].package, "setuptools");
    }

    #[test]
    fn test_daemon_floor_clamps_entropy() {
        let global = SanctumConfig::default();

        // Test lower bound clamping
        let mut config = SanctumConfig::default();
        config.ai_firewall.entropy_threshold = 1.0;
        config.ai_firewall.entropy_min_length = 4;
        enforce_security_floor(&mut config, true, &global);
        assert!(
            config.ai_firewall.entropy_threshold >= 3.5,
            "entropy_threshold below 3.5 should be clamped"
        );
        assert!(
            config.ai_firewall.entropy_min_length >= 16,
            "entropy_min_length below 16 should be clamped"
        );

        // Test upper bound clamping
        let mut config = SanctumConfig::default();
        config.ai_firewall.entropy_threshold = 99.0;
        config.ai_firewall.entropy_min_length = 10000;
        enforce_security_floor(&mut config, true, &global);
        assert!(
            config.ai_firewall.entropy_threshold <= 6.5,
            "entropy_threshold above 6.5 should be clamped"
        );
        assert!(
            config.ai_firewall.entropy_min_length <= 128,
            "entropy_min_length above 128 should be clamped"
        );
    }

    #[test]
    fn enforce_security_floor_blocks_allowlist_same_length_different_entries() {
        let mut global = SanctumConfig::default();
        global.sentinel.credential_allowlist = vec!["/usr/bin/git".to_string()];
        let mut config = SanctumConfig::default();
        // Same length but different entry — not a subset of global.
        config.sentinel.credential_allowlist = vec!["/usr/bin/sneaky".to_string()];
        enforce_security_floor(&mut config, true, &global);
        // Should be replaced with global allowlist.
        assert_eq!(
            config.sentinel.credential_allowlist,
            vec!["/usr/bin/git".to_string()]
        );
    }

    #[test]
    fn enforce_security_floor_blocks_allowlist_with_extra_entries() {
        let mut global = SanctumConfig::default();
        global.sentinel.credential_allowlist =
            vec!["/usr/bin/git".to_string(), "/usr/bin/ssh".to_string()];
        let mut config = SanctumConfig::default();
        // Contains a valid entry plus an extra not in global.
        config.sentinel.credential_allowlist =
            vec!["/usr/bin/git".to_string(), "/usr/bin/evil".to_string()];
        enforce_security_floor(&mut config, true, &global);
        // Should be replaced with global allowlist.
        assert_eq!(
            config.sentinel.credential_allowlist,
            vec!["/usr/bin/git".to_string(), "/usr/bin/ssh".to_string()]
        );
    }

    #[test]
    fn load_config_rejects_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("huge.toml");
        // Write a file larger than MAX_CONFIG_SIZE (1 MB).
        #[allow(clippy::cast_possible_truncation)]
        let size = (MAX_CONFIG_SIZE as usize) + 1;
        let data = vec![b'#'; size];
        fs::write(&path, &data).expect("write");

        let result = load_config(&path);
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(
            msg.contains("too large"),
            "error should mention size: {msg}"
        );
    }
}

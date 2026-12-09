//! `sanctum config` — View, edit, validate, inspect effective layers, and export schema.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use sanctum_firewall::policy_engine;
use sanctum_types::errors::CliError;
use sanctum_types::ipc::IpcCommand;
use sanctum_types::policy_loader;

use crate::{ipc_client, ConfigAction};

/// Run the config command.
pub fn run(action: Option<&ConfigAction>, edit: bool, recommended: bool) -> Result<(), CliError> {
    if let Some(sub) = action {
        return match sub {
            ConfigAction::Validate => cmd_validate(),
            ConfigAction::Show { effective } => cmd_show(*effective),
            ConfigAction::Schema => cmd_schema(),
        };
    }

    if recommended {
        #[allow(clippy::print_stdout)]
        {
            print!("{}", recommended_config());
        }
        return Ok(());
    }

    if edit {
        return cmd_edit();
    }

    cmd_show(false)
}

/// Validate effective configuration (TOML syntax, unknown fields, semantic bounds, regexes, CEL rules).
fn cmd_validate() -> Result<(), CliError> {
    let resolved = policy_loader::load_effective_config()
        .map_err(|e| CliError::InvalidArgs(format!("configuration validation failed: {e}")))?;

    let mut errors = resolved.config.validate_semantics();
    errors.extend(policy_engine::validate_all_cel_rules(&resolved.config));

    #[allow(clippy::print_stdout)]
    {
        if resolved.layers.is_empty() {
            println!("Config layers: (built-in defaults only)");
        } else {
            println!("Config layers (lowest -> highest precedence):");
            for layer in &resolved.layers {
                println!("  - {layer}");
            }
        }
        for clamp in &resolved.floor_clamps {
            println!("  [FLOOR CLAMP] {clamp}");
        }
        for diag in &resolved.diagnostics {
            println!("  [DIAGNOSTIC]  {diag}");
        }
    }

    if errors.is_empty() {
        #[allow(clippy::print_stdout)]
        {
            println!(
                "Configuration is valid (profile: {:?}).",
                resolved.config.profile
            );
        }
        Ok(())
    } else {
        #[allow(clippy::print_stderr)]
        {
            for err in &errors {
                eprintln!("error: {err}");
            }
        }
        Err(CliError::InvalidArgs(format!(
            "configuration has {} validation error(s)",
            errors.len()
        )))
    }
}

/// Show raw config file or effective merged Policy Engine v2 configuration.
fn cmd_show(effective: bool) -> Result<(), CliError> {
    if effective {
        let resolved = policy_loader::load_effective_config()
            .map_err(|e| CliError::InvalidArgs(format!("failed to resolve config: {e}")))?;
        let rendered = toml::to_string_pretty(&resolved.config)
            .map_err(|e| CliError::CommandFailed(format!("failed to serialize config: {e}")))?;

        #[allow(clippy::print_stdout)]
        {
            println!("# Effective Sanctum Configuration");
            if resolved.layers.is_empty() {
                println!("# Layers: built-in defaults only");
            } else {
                println!("# Layers:");
                for layer in &resolved.layers {
                    println!("#   - {layer}");
                }
            }
            for clamp in &resolved.floor_clamps {
                println!("# Floor clamp: {clamp}");
            }
            for diag in &resolved.diagnostics {
                println!("# Diagnostic: {diag}");
            }
            print!("{rendered}");
        }
        return Ok(());
    }

    match find_config_path() {
        Some(path) => {
            let content = fs::read_to_string(&path)?;
            #[allow(clippy::print_stdout)]
            {
                println!("Configuration: {}", path.display());
                println!("{:-<72}", "");
                println!("{content}");
            }
        }
        None => {
            #[allow(clippy::print_stdout)]
            {
                println!("No configuration file found.");
                println!();
                println!("Run `sanctum init` to create one, or `sanctum config --edit` to create and edit.");
                println!();
                println!("Current defaults:");
                println!("{:-<72}", "");
                println!("{}", default_config());
            }
        }
    }
    Ok(())
}

const CONFIG_SCHEMA: &str = include_str!("config.schema.json");

/// Print the editor schema for a single TOML policy layer.
fn cmd_schema() -> Result<(), CliError> {
    std::io::stdout()
        .lock()
        .write_all(CONFIG_SCHEMA.as_bytes())?;
    Ok(())
}

/// Split an `$EDITOR` string like `code --wait` into `(program, args)`.
fn split_editor_command(editor: &str) -> (String, Vec<String>) {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;

    for ch in editor.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }

    if parts.is_empty() {
        ("vi".to_string(), Vec::new())
    } else {
        let prog = parts.remove(0);
        (prog, parts)
    }
}

fn cmd_edit() -> Result<(), CliError> {
    let editor = std::env::var("EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .unwrap_or_else(|_| {
            #[allow(clippy::print_stderr)]
            {
                eprintln!("Opening in vi (set $EDITOR to change)...");
            }
            "vi".to_string()
        });

    let path = if let Some(p) = find_config_path() {
        p
    } else {
        let paths = sanctum_types::paths::WellKnownPaths::default();
        let config_file = paths.global_config_path();
        if let Some(parent) = paths.config_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        sanctum_types::fs_safety::ensure_secure_dir(&paths.config_dir)?;

        if !config_file.exists() {
            let tmp_path = config_file.with_extension(format!("tmp.{}", std::process::id()));
            {
                let mut file = sanctum_types::fs_safety::safe_create_exclusive(&tmp_path)?;
                file.write_all(default_config().as_bytes())?;
                file.sync_all()?;
            }
            if let Err(e) = fs::rename(&tmp_path, &config_file) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        }
        config_file
    };

    #[allow(clippy::print_stdout)]
    {
        println!("Opening {} in {editor}...", path.display());
    }

    let (program, args) = split_editor_command(&editor);
    let status = std::process::Command::new(&program)
        .args(&args)
        .arg(&path)
        .status()
        .map_err(|e| CliError::CommandFailed(format!("failed to open editor '{editor}': {e}")))?;

    if !status.success() {
        return Err(CliError::CommandFailed(
            "editor exited with error".to_string(),
        ));
    }

    // Validate immediately after editing so typos are caught right away.
    cmd_validate()?;

    // Best-effort hot reload if daemon is running.
    if ipc_client::send_command(&IpcCommand::ReloadConfig).is_ok() {
        #[allow(clippy::print_stdout)]
        {
            println!("Daemon reloaded with updated configuration.");
        }
    }

    Ok(())
}

fn find_config_path() -> Option<PathBuf> {
    let local = PathBuf::from(".sanctum/config.toml");
    if local.exists() {
        return Some(local);
    }

    let paths = sanctum_types::paths::WellKnownPaths::default();
    let global = paths.global_config_path();
    if global.exists() {
        return Some(global);
    }

    None
}

const fn default_config() -> &'static str {
    r#"# Sanctum configuration (Policy Engine v2)
# Validate with: sanctum config validate
# Inspect merged layers: sanctum config show --effective

config_version = 2
profile = "balanced"

[sentinel]
watch_pth = true
watch_credentials = true
watch_network = false
pth_response = "quarantine"

[ai_firewall]
redact_credentials = true
claude_hooks = true
mcp_audit = true

[budgets]
# default_session = "$50"
# default_daily = "$200"
# total_daily = "$250"
alert_at_percent = 75

[proxy]
mode = "mitm"
listen_port = 9847
"#
}

const fn recommended_config() -> &'static str {
    r#"# Sanctum recommended production configuration (Policy Engine v2)
# Generated by: sanctum config --recommended
# Validate with: sanctum config validate

config_version = 2
profile = "balanced"  # audit | balanced | strict | paranoid

[fail_mode]
on_config_error = "block"
on_registry_timeout = "warn"
on_registry_error = "warn"
on_cel_error = "block"
on_oversized_file = "quarantine"

[sentinel]
watch_pth = true
watch_credentials = true
watch_network = true
pth_response = "quarantine"

[sentinel.network]
poll_interval_secs = 30
exfiltration_warn_bytes = 5242880       # 5 MB
exfiltration_block_bytes = 20971520     # 20 MB
exfiltration_window_secs = 60
exfiltration_host_allowlist = []

[sentinel.homebrew]
allowlist = []
trusted_taps = ["homebrew/core", "homebrew/cask", "homebrew/services", "homebrew/bundle"]
warn_untrusted_taps = true
warn_no_quarantine = true
block_external_formula_installs = true
warn_brewfile = true

[sentinel.nuget]
allowlist = []
trusted_sources = ["https://api.nuget.org/v3/index.json"]
warn_implicit_restore = true

[sentinel.maven]
allowlist = []
trusted_prefixes = ["org.apache.", "com.google.", "org.springframework.", "org.jetbrains.", "io.micrometer."]
warn_wrapper_download = true

[sentinel.gradle]
allowlist = []
trusted_prefixes = ["org.apache.", "com.google.", "org.springframework.", "org.jetbrains.", "io.micrometer."]
warn_dynamic_versions = true

[ai_firewall]
redact_credentials = true
claude_hooks = true
mcp_audit = true
check_package_existence = true
package_check_timeout_ms = 5000
default_mcp_policy = "deny"

[ai_firewall.docker]
trusted_registries = ["docker.io", "ghcr.io", "gcr.io", "public.ecr.aws", "registry.k8s.io"]
warn_latest = true
warn_remote_add = true
warn_pipe_install = true

[packages]
action_on_typosquat = "block"

# Example: per-server MCP policy (Policy Engine v2)
[mcp]
scan_arguments_for_secrets = true

[mcp.servers.filesystem]
allow_tools = ["read_file", "list_directory"]
deny_tools = ["delete_*"]
restricted_paths = ["/etc/*", "~/.ssh/*", "~/.aws/*"]

# Example: Universal CEL policy rule (scopes: all | bash | read | write | mcp | network | proxy)
[[rules]]
id = "ask-before-force-push"
scope = "bash"
when = 'command.contains("git push") && (command.contains("--force") || command.contains(" -f"))'
action = "ask"
message = "Force-pushing requires explicit developer approval"

[sandbox]
backend = "nono"
fail_closed = true
allow_network_hosts = []
extra_read_paths = []
extra_write_paths = []

[budgets]
default_session = "$50"
default_daily = "$200"
total_daily = "$250"
alert_at_percent = 75

[budgets.providers.anthropic]
session = "$30"
daily = "$100"
allowed_models = ["claude-opus-4-*", "claude-sonnet-4-*", "claude-haiku-4-*"]

[budgets.providers.openai]
session = "$30"
daily = "$100"
allowed_models = ["gpt-5*", "gpt-4.1*", "gpt-4o*", "o3*", "o4-mini*"]

[budgets.providers.google]
session = "$20"
daily = "$80"
allowed_models = ["gemini-3*", "gemini-2.5-*"]

[budgets.providers.xai]
session = "$20"
daily = "$80"
allowed_models = ["grok-4*"]

[proxy]
enabled = false
mode = "mitm"  # mitm | gateway | both
listen_port = 9847
ca_validity_days = 365
allow_blind_tunnel_ports = [443]
"#
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn schema_matches_root_keys_and_fail_mode_defaults() {
        let schema: serde_json::Value = serde_json::from_str(CONFIG_SCHEMA).unwrap();
        let defaults =
            serde_json::to_value(sanctum_types::config::SanctumConfig::default()).unwrap();
        let fields = schema["properties"].as_object().unwrap();
        let defaults = defaults.as_object().unwrap();
        assert_eq!(
            fields.keys().collect::<std::collections::BTreeSet<_>>(),
            defaults.keys().collect()
        );
        assert_eq!(fields["profile"]["default"], defaults["profile"]);
        assert!(fields["config_version"].get("default").is_none());
        let modes = schema["$defs"]["FailModeConfig"]["properties"]
            .as_object()
            .unwrap();
        let actual = defaults["fail_mode"].as_object().unwrap();
        assert_eq!(modes.len(), actual.len());
        for (key, value) in actual {
            assert_eq!(modes[key]["default"], *value);
        }
    }

    #[test]
    fn schema_distinguishes_omittable_rule_fields_and_unsupported_policy_controls() {
        let schema: serde_json::Value = serde_json::from_str(CONFIG_SCHEMA).unwrap();
        let defs = &schema["$defs"];
        let minimal_rule: sanctum_types::config::PolicyRule =
            toml::from_str("id = 'fixture'\nwhen = 'true'").unwrap();
        assert_eq!(
            defs["PolicyRule"]["required"],
            serde_json::json!(["id", "when"])
        );
        let rule = &defs["PolicyRule"]["properties"];
        assert_eq!(
            rule["action"]["default"],
            serde_json::to_value(minimal_rule.action).unwrap()
        );
        assert_eq!(
            rule["scope"]["default"],
            serde_json::to_value(minimal_rule.scope).unwrap()
        );
        assert_eq!(
            defs["PackagesPolicyConfig"]["properties"]["min_age_hours"]["type"],
            "integer"
        );
        assert_eq!(
            defs["McpPolicyV2Config"]["properties"]["pin_schemas"]["const"],
            false
        );
        assert_eq!(
            defs["BudgetConfig"]["properties"]["total_monthly"]["$ref"],
            "#/$defs/BudgetAmount"
        );
        assert!(defs["ProviderBudgetConfig"]["properties"]["api_format"]["enum"].is_array());
    }

    #[test]
    fn recommended_config_parses_and_validates() {
        let cfg = toml::from_str::<sanctum_types::config::SanctumConfig>(recommended_config())
            .expect("recommended config should parse as valid TOML");
        let semantic_errors = cfg.validate_semantics();
        assert!(
            semantic_errors.is_empty(),
            "recommended config should pass semantic validation: {semantic_errors:?}"
        );
        let cel_errors = policy_engine::validate_all_cel_rules(&cfg);
        assert!(
            cel_errors.is_empty(),
            "recommended config CEL rules should compile: {cel_errors:?}"
        );
    }

    #[test]
    fn default_config_parses_as_valid_toml() {
        let cfg = toml::from_str::<sanctum_types::config::SanctumConfig>(default_config())
            .expect("default config should parse");
        assert!(cfg.validate_semantics().is_empty());
    }

    #[test]
    fn split_editor_command_handles_flags_and_quotes() {
        let (prog, args) = split_editor_command("code --wait --new-window");
        assert_eq!(prog, "code");
        assert_eq!(args, vec!["--wait", "--new-window"]);

        let (prog2, args2) = split_editor_command("\"/Applications/Visual Studio Code\" --wait");
        assert_eq!(prog2, "/Applications/Visual Studio Code");
        assert_eq!(args2, vec!["--wait"]);
    }
}

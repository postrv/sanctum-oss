//! `sanctum policy` — Dry-run and explain Policy Engine v2 decisions.
//!
//! Subcommands:
//! - `test`    — Evaluate a bash command, file read/write, or MCP tool call against effective policy
//! - `explain` — Detailed trace showing config layers, security floor clamps, active exceptions, and decision

use sanctum_firewall::hooks::claude;
use sanctum_firewall::hooks::protocol::{HookDecision, HookInput, SecretPolicyContext};
use sanctum_firewall::policy_engine;
use sanctum_types::errors::CliError;
use sanctum_types::policy_loader;
use serde_json::json;

use crate::commands::hook::{attach_runtime_policies, build_package_manager_configs};
use crate::PolicyActionCli;

/// Run the policy subcommand.
pub fn run(action: &PolicyActionCli) -> Result<(), CliError> {
    match action {
        PolicyActionCli::Test {
            bash,
            read,
            write,
            content,
            mcp,
            args,
            json,
        } => evaluate(
            bash.as_deref(),
            read.as_deref(),
            write.as_deref(),
            content.as_deref(),
            mcp.as_deref(),
            args.as_deref(),
            *json,
            false,
        ),
        PolicyActionCli::Explain {
            bash,
            read,
            write,
            content,
            mcp,
            args,
            json,
        } => evaluate(
            bash.as_deref(),
            read.as_deref(),
            write.as_deref(),
            content.as_deref(),
            mcp.as_deref(),
            args.as_deref(),
            *json,
            true,
        ),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate(
    bash: Option<&str>,
    read_path: Option<&str>,
    write_path: Option<&str>,
    write_content: Option<&str>,
    mcp_tool: Option<&str>,
    mcp_args: Option<&str>,
    json_output: bool,
    explain: bool,
) -> Result<(), CliError> {
    let target_count = usize::from(bash.is_some())
        + usize::from(read_path.is_some())
        + usize::from(write_path.is_some())
        + usize::from(mcp_tool.is_some());

    if target_count != 1 {
        return Err(CliError::InvalidArgs(
            "specify exactly one of --bash, --read, --write, or --mcp".to_string(),
        ));
    }

    let resolved = policy_loader::load_effective_config()
        .map_err(|e| CliError::InvalidArgs(format!("configuration error: {e}")))?;
    let config = resolved.config;
    let pkg_configs = build_package_manager_configs(&config);

    let (action_label, mut input) = if let Some(cmd) = bash {
        (
            "pre-bash",
            HookInput {
                tool_name: "Bash".to_owned(),
                tool_input: json!({ "command": cmd }),
                tool_response: serde_json::Value::Null,
                config: Some(config.ai_firewall.clone()),
                full_config: Some(config.clone()),
                harness: Some("cli-policy-test".to_owned()),
                entropy_allowlist: Vec::new(),
                secret_policy: SecretPolicyContext::default(),
            },
        )
    } else if let Some(path) = read_path {
        (
            "pre-read",
            HookInput {
                tool_name: "Read".to_owned(),
                tool_input: json!({ "file_path": path }),
                tool_response: serde_json::Value::Null,
                config: Some(config.ai_firewall.clone()),
                full_config: Some(config.clone()),
                harness: Some("cli-policy-test".to_owned()),
                entropy_allowlist: Vec::new(),
                secret_policy: SecretPolicyContext::default(),
            },
        )
    } else if let Some(path) = write_path {
        (
            "pre-write",
            HookInput {
                tool_name: "Write".to_owned(),
                tool_input: json!({
                    "file_path": path,
                    "content": write_content.unwrap_or(""),
                }),
                tool_response: serde_json::Value::Null,
                config: Some(config.ai_firewall.clone()),
                full_config: Some(config.clone()),
                harness: Some("cli-policy-test".to_owned()),
                entropy_allowlist: Vec::new(),
                secret_policy: SecretPolicyContext::default(),
            },
        )
    } else {
        let tool = mcp_tool.unwrap_or_default();
        let parsed_args: serde_json::Value = match mcp_args {
            Some(raw) => serde_json::from_str(raw)
                .map_err(|e| CliError::InvalidArgs(format!("invalid --args JSON: {e}")))?,
            None => json!({}),
        };
        (
            "pre-mcp",
            HookInput {
                tool_name: tool.to_owned(),
                tool_input: parsed_args,
                tool_response: serde_json::Value::Null,
                config: Some(config.ai_firewall.clone()),
                full_config: Some(config.clone()),
                harness: Some("cli-policy-test".to_owned()),
                entropy_allowlist: Vec::new(),
                secret_policy: SecretPolicyContext::default(),
            },
        )
    };

    attach_runtime_policies(&mut input);

    let output = match action_label {
        "pre-bash" => claude::pre_bash_with_configs(&input, &pkg_configs),
        "pre-read" => claude::pre_read(&input),
        "pre-write" => claude::pre_write_with_configs(&input, &pkg_configs),
        "pre-mcp" => claude::pre_mcp_tool_use(&input, None),
        _ => unreachable!(),
    };

    let decision_str = match output.decision {
        HookDecision::Allow => "ALLOW",
        HookDecision::Warn => "WARN",
        HookDecision::Ask => "ASK",
        HookDecision::Block => "BLOCK",
    };

    let cel_errors = policy_engine::validate_all_cel_rules(&config);
    let active_exceptions: Vec<&str> = config
        .exceptions
        .iter()
        .filter(|e| !is_expired(e.expires_at.as_deref()))
        .map(|e| e.reason.as_str())
        .collect();

    if json_output {
        let obj = json!({
            "action": action_label,
            "decision": decision_str,
            "message": output.message,
            "profile": format!("{:?}", config.profile),
            "layers": resolved.layers,
            "floor_clamps": resolved.floor_clamps,
            "diagnostics": resolved.diagnostics,
            "cel_errors": cel_errors,
            "active_exceptions_count": active_exceptions.len(),
        });
        let rendered = serde_json::to_string_pretty(&obj)
            .map_err(|e| CliError::CommandFailed(format!("serialization error: {e}")))?;
        #[allow(clippy::print_stdout)]
        {
            println!("{rendered}");
        }
    } else {
        #[allow(clippy::print_stdout)]
        {
            println!("Decision: {decision_str} ({action_label})");
            if let Some(ref msg) = output.message {
                println!("Reason:   {msg}");
            }
            if explain {
                println!();
                println!("Policy Trace");
                println!("------------");
                println!("Profile:  {:?}", config.profile);
                if resolved.layers.is_empty() {
                    println!("Layers:   built-in defaults only");
                } else {
                    println!("Layers:");
                    for layer in &resolved.layers {
                        println!("  - {layer}");
                    }
                }
                if !resolved.floor_clamps.is_empty() {
                    println!("Security floor clamps:");
                    for clamp in &resolved.floor_clamps {
                        println!("  - {clamp}");
                    }
                }
                if !config.rules.is_empty() {
                    println!("Universal CEL rules loaded: {}", config.rules.len());
                }
                if !active_exceptions.is_empty() {
                    println!("Active scoped exceptions:   {}", active_exceptions.len());
                }
                if !cel_errors.is_empty() {
                    println!("CEL compile warnings:");
                    for err in &cel_errors {
                        println!("  - {err}");
                    }
                }
            }
        }
    }

    Ok(())
}

fn is_expired(expires: Option<&str>) -> bool {
    let Some(raw) = expires else {
        return false;
    };
    time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
        .map(|dt| dt <= time::OffsetDateTime::now_utc())
        .unwrap_or(true)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn policy_test_requires_exactly_one_target() {
        let err = evaluate(None, None, None, None, None, None, false, false);
        assert!(err.is_err());

        let err2 = evaluate(
            Some("ls"),
            Some("/etc/passwd"),
            None,
            None,
            None,
            None,
            false,
            false,
        );
        assert!(err2.is_err());
    }

    #[test]
    fn policy_test_bash_succeeds() {
        let res = evaluate(Some("ls -la"), None, None, None, None, None, true, true);
        assert!(res.is_ok());
    }
}

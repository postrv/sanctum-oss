//! `sanctum run` — Run a command under Sanctum firewall, proxy, and fail-closed `nono` containment.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::Stdio;

use super::hook::{attach_runtime_policies, build_package_manager_configs};
use sanctum_firewall::hooks::claude::pre_bash_with_configs;
use sanctum_firewall::hooks::protocol::{HookDecision, HookInput, SecretPolicyContext};
use sanctum_types::config::SanctumConfig;
use sanctum_types::errors::CliError;

/// Wait for the daemon IPC endpoint to become reachable, polling up to 2 seconds.
fn wait_for_daemon_ready(paths: &sanctum_types::paths::WellKnownPaths) -> bool {
    let endpoint = paths.ipc_endpoint();
    for _ in 0..20 {
        if sanctum_types::ipc_transport::connect_sync(&endpoint).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

/// Compile Sanctum's `[sandbox]` policy into strict `nono` CLI arguments.
///
/// If `config.sandbox.profile` is set, delegates to `nono run --profile <name>`.
/// Otherwise constructs a least-privilege `nono run` invocation granting RW only
/// to the current workspace and configured extra paths, plus explicit network hosts.
#[must_use]
pub fn build_nono_args(config: &SanctumConfig, cwd: &Path, command: &[String]) -> Vec<String> {
    let mut args = vec!["run".to_owned()];
    if let Some(ref profile) = config.sandbox.profile {
        args.push("--profile".to_owned());
        args.push(profile.clone());
    } else {
        args.push("--allow".to_owned());
        args.push(cwd.display().to_string());
        if config.sandbox.allow_network_hosts.is_empty() {
            args.push("--block-net".to_owned());
        }
    }
    for read_path in &config.sandbox.extra_read_paths {
        args.push("--read".to_owned());
        args.push(read_path.clone());
    }
    for write_path in &config.sandbox.extra_write_paths {
        args.push("--allow".to_owned());
        args.push(write_path.clone());
    }
    for host in &config.sandbox.allow_network_hosts {
        args.push("--allow-domain".to_owned());
        args.push(host.clone());
    }
    args.push("--".to_owned());
    args.extend_from_slice(command);
    args
}

/// Require an affirmative answer on a real terminal; a piped stdin belongs to the child.
fn confirm_run(reason: &str) -> Result<(), CliError> {
    let mut stderr = std::io::stderr().lock();
    if !std::io::stdin().is_terminal() || !stderr.is_terminal() {
        return Err(CliError::CommandFailed(format!(
            "interactive approval required: {reason}"
        )));
    }
    write!(stderr, "{reason}\nAllow this run? [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CliError::CommandFailed("approval declined".to_owned()))
    }
}

/// Run a command with Sanctum protections:
/// 1. Loads effective layered policy (fail-closed on config parse errors).
/// 2. Evaluates the command through `sanctum-firewall` (`pre-bash` + package & Policy v2 rules).
/// 3. Ensures `sanctum-daemon` is running (respecting `fail_mode.on_daemon_unavailable`).
/// 4. If `--sandbox` is requested, runs inside `nono` (FAIL-CLOSED when `nono` is missing
///    and `sandbox.fail_closed` / `fail_mode.on_sandbox_unavailable` is blocking!).
/// 5. Exports `SANCTUM_ACTIVE=1` and proxy env vars when `[proxy] enabled = true`.
///
/// # Errors
///
/// Returns `CliError` on empty command, config parse error, firewall block,
/// missing sandbox backend (fail-closed), or execution failure.
#[allow(clippy::too_many_lines)]
pub fn run(sandbox: bool, command: &[String]) -> Result<(), CliError> {
    if command.is_empty() {
        return Err(CliError::InvalidArgs("no command specified".to_string()));
    }

    // 1. Load unified effective config (fail-closed on invalid TOML).
    let resolved = sanctum_types::policy_loader::load_effective_config()
        .map_err(|e| CliError::CommandFailed(format!("configuration error (fail-closed): {e}")))?;
    let config = resolved.config;
    let paths = sanctum_types::paths::WellKnownPaths::default();
    if config.packages.registry_proxy {
        if !config.proxy.enabled {
            return Err(CliError::InvalidArgs(
                "packages.registry_proxy requires proxy.enabled = true".to_owned(),
            ));
        }
        super::proxy::verify_registry_proxy(&paths.data_dir, &config)?;
    }

    // 2. Evaluate the command through Sanctum's AI firewall BEFORE executing!
    let joined_cmd = shlex::try_join(command.iter().map(String::as_str))
        .map_err(|e| CliError::InvalidArgs(format!("invalid command argument: {e}")))?;
    let mut hook_input = HookInput {
        tool_name: "Bash".to_owned(),
        tool_input: serde_json::json!({ "command": joined_cmd }),
        tool_response: serde_json::Value::Null,
        config: Some(config.ai_firewall.clone()),
        full_config: Some(config.clone()),
        entropy_allowlist: Vec::new(),
        secret_policy: SecretPolicyContext::default(),
        harness: Some("cli".to_owned()),
    };
    attach_runtime_policies(&mut hook_input);
    let pkg_cfgs = build_package_manager_configs(&config);
    let verdict = pre_bash_with_configs(&hook_input, &pkg_cfgs);
    match verdict.decision {
        HookDecision::Block => {
            let reason = verdict
                .message
                .unwrap_or_else(|| "blocked by Sanctum policy".to_owned());
            return Err(CliError::CommandFailed(reason));
        }
        HookDecision::Ask => confirm_run(
            verdict
                .message
                .as_deref()
                .unwrap_or("Policy requires approval"),
        )?,
        HookDecision::Warn => {
            if let Some(msg) = verdict.message {
                #[allow(clippy::print_stderr)]
                {
                    eprintln!("Sanctum warning: {msg}");
                }
            }
        }
        HookDecision::Allow => {}
    }

    // 3. Ensure daemon is reachable (cross-platform IPC probe, works on Windows named pipes too!).
    let endpoint = paths.ipc_endpoint();
    if sanctum_types::ipc_transport::connect_sync(&endpoint).is_err() {
        #[allow(clippy::print_stdout)]
        {
            println!("Starting Sanctum daemon...");
        }
        let daemon_bin = super::daemon_binary();

        let spawned = daemon_bin.is_some_and(|binary| {
            std::process::Command::new(binary)
                .arg("start")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
        });

        let ready = spawned && wait_for_daemon_ready(&paths);
        if !ready {
            if config.fail_mode.on_daemon_unavailable == sanctum_types::config::PolicyAction::Ask {
                confirm_run("Sanctum daemon unavailable. Continue with firewall policy only?")?;
            }
            if config.fail_mode.on_daemon_unavailable.is_blocking() {
                return Err(CliError::CommandFailed(
                    "Sanctum daemon failed to start and fail_mode.on_daemon_unavailable = block"
                        .to_owned(),
                ));
            }
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "Warning: daemon did not become ready within 2 seconds. Continuing with firewall policy active."
                );
            }
        }
    }

    // 4. Sandbox via fail-closed `nono` backend when `--sandbox` is requested.
    let cwd = std::env::current_dir()?;
    let sandbox = sandbox || config.profile == sanctum_types::config::SecurityProfile::Paranoid;
    let (program, args) = if sandbox {
        if let Some(nono_path) = super::find_in_path("nono") {
            #[allow(clippy::print_stdout)]
            {
                println!("Running inside fail-closed nono kernel sandbox...");
            }
            let nono_args = build_nono_args(&config, &cwd, command);
            (nono_path.to_string_lossy().to_string(), nono_args)
        } else {
            let must_fail_closed =
                config.sandbox.fail_closed || config.fail_mode.on_sandbox_unavailable.is_blocking();
            if must_fail_closed {
                return Err(CliError::CommandFailed(
                    "Blocked (fail-closed): --sandbox was requested but `nono` is not installed.\n\
                     Install nono from https://nono.sh (e.g. `brew install nono`) or explicitly set \
                     `[sandbox] fail_closed = false` in ~/.sanctum/config.toml."
                        .to_owned(),
                ));
            }
            if config.fail_mode.on_sandbox_unavailable == sanctum_types::config::PolicyAction::Ask {
                confirm_run("Sandbox unavailable. Run without OS containment?")?;
            }
            #[allow(clippy::print_stderr)]
            {
                eprintln!(
                    "Warning: --sandbox specified but nono is not installed (sandbox.fail_closed = false). Running without sandbox."
                );
            }
            (command[0].clone(), command[1..].to_vec())
        }
    } else {
        (command[0].clone(), command[1..].to_vec())
    };

    // 5. Execute command with `SANCTUM_ACTIVE=1` and proxy env vars when proxy is enabled.
    let mut cmd = std::process::Command::new(&program);
    cmd.args(&args).env("SANCTUM_ACTIVE", "1");
    if config.proxy.enabled {
        let proxy_url = format!("http://127.0.0.1:{}", config.proxy.listen_port);
        if config.proxy.mode == sanctum_types::config::ProxyMode::Gateway {
            cmd.env("OPENAI_BASE_URL", format!("{proxy_url}/openai/v1"))
                .env("ANTHROPIC_BASE_URL", format!("{proxy_url}/anthropic"));
        } else {
            cmd.env("HTTPS_PROXY", &proxy_url)
                .env("https_proxy", &proxy_url)
                .env("HTTP_PROXY", &proxy_url)
                .env("http_proxy", &proxy_url);
            let ca_path = sanctum_proxy::ca::default_cert_path(&paths.data_dir);
            if ca_path.exists() {
                cmd.env("NODE_EXTRA_CA_CERTS", &ca_path)
                    .env("SSL_CERT_FILE", &ca_path)
                    .env("REQUESTS_CA_BUNDLE", &ca_path);
            }
        }
        if config.packages.registry_proxy {
            let npm_reg = format!("{proxy_url}/registry/npm");
            let pypi_index = format!("{proxy_url}/registry/pypi/simple/");
            let no_proxy = ["no_proxy", "NO_PROXY"]
                .into_iter()
                .filter_map(|key| std::env::var(key).ok())
                .chain(std::iter::once("127.0.0.1".to_owned()))
                .collect::<Vec<_>>()
                .join(",");
            cmd.env("no_proxy", &no_proxy)
                .env("NO_PROXY", no_proxy)
                .env("npm_config_registry", &npm_reg)
                .env("NPM_CONFIG_REGISTRY", &npm_reg)
                .env("YARN_NPM_REGISTRY_SERVER", &npm_reg)
                .env("PIP_INDEX_URL", &pypi_index)
                .env("UV_DEFAULT_INDEX", &pypi_index)
                .env("UV_INDEX_URL", &pypi_index)
                .env_remove("PIP_EXTRA_INDEX_URL")
                .env_remove("UV_EXTRA_INDEX_URL")
                .env_remove("UV_INDEX");
        }
    }

    let status = cmd
        .status()
        .map_err(|e| CliError::CommandFailed(format!("failed to execute '{program}': {e}")))?;

    if !status.success() {
        let code = status.code().unwrap_or(1);
        std::process::exit(code);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_nono_args_uses_workspace_and_policy_grants() {
        let mut cfg = SanctumConfig::default();
        cfg.sandbox.extra_read_paths.push("/opt/sdk".to_owned());
        cfg.sandbox
            .allow_network_hosts
            .push("api.anthropic.com".to_owned());

        let args = build_nono_args(
            &cfg,
            Path::new("/work/repo"),
            &["claude".to_owned(), "--help".to_owned()],
        );
        assert_eq!(args[0], "run");
        assert!(args.contains(&"--allow".to_owned()));
        assert!(args.contains(&"/work/repo".to_owned()));
        assert!(args.contains(&"--read".to_owned()));
        assert!(args.contains(&"/opt/sdk".to_owned()));
        assert!(args.contains(&"--allow-domain".to_owned()));
        assert!(!args.contains(&"--block-net".to_owned()));
        assert!(args.contains(&"api.anthropic.com".to_owned()));
        assert_eq!(&args[args.len() - 3..], &["--", "claude", "--help"]);
    }

    #[test]
    fn generated_sandbox_without_network_grants_blocks_egress() {
        let args = build_nono_args(
            &SanctumConfig::default(),
            Path::new("/work/repo"),
            &["echo".into()],
        );
        assert!(args.contains(&"--block-net".into()));
    }

    #[test]
    fn build_nono_args_uses_named_profile_when_configured() {
        let mut cfg = SanctumConfig::default();
        cfg.sandbox.profile = Some("claude-code".to_owned());
        let args = build_nono_args(&cfg, Path::new("/work/repo"), &["claude".to_owned()]);
        assert_eq!(
            args,
            vec!["run", "--profile", "claude-code", "--", "claude"]
        );
    }
}

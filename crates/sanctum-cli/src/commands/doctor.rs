//! `sanctum doctor` — Validate Sanctum installation health.

use sanctum_firewall::policy_engine;
use sanctum_types::errors::CliError;
use sanctum_types::ipc::IpcCommand;
use sanctum_types::paths::WellKnownPaths;
use sanctum_types::policy_loader;

use crate::ipc_client;

#[derive(Debug)]
enum CheckResult {
    Pass(String),
    Warn(String),
    Fail(String),
}

struct Check {
    name: &'static str,
    result: CheckResult,
}

impl Check {
    const fn label(&self) -> &'static str {
        match &self.result {
            CheckResult::Pass(_) => "[PASS]",
            CheckResult::Warn(_) => "[WARN]",
            CheckResult::Fail(_) => "[FAIL]",
        }
    }

    fn detail(&self) -> &str {
        match &self.result {
            CheckResult::Pass(s) | CheckResult::Warn(s) | CheckResult::Fail(s) => s,
        }
    }
}

/// Run the doctor command — check installation health.
///
/// # Errors
///
/// Returns `CliError::Io` if output cannot be written.
#[allow(clippy::too_many_lines)]
pub fn run() -> Result<(), CliError> {
    let paths = WellKnownPaths::default();

    let checks = vec![
        Check {
            name: "sanctum binary",
            result: check_sanctum_binary(),
        },
        Check {
            name: "sanctum-daemon binary",
            result: check_daemon_binary(),
        },
        Check {
            name: "Daemon",
            result: check_daemon_reachable(),
        },
        Check {
            name: "Config",
            result: check_config(policy_loader::load_effective_config()),
        },
        Check {
            name: "Data directories",
            result: check_data_dirs(&paths),
        },
        Check {
            name: "Python",
            result: check_python(),
        },
        Check {
            name: "nono sandbox",
            result: check_nono(),
        },
        Check {
            name: "npm ignore-scripts",
            result: check_npm_ignore_scripts(),
        },
        Check {
            name: "Node.js",
            result: check_node(),
        },
        Check {
            name: "Proxy CA",
            result: check_proxy_ca(&paths),
        },
        Check {
            name: "Claude hooks",
            result: check_agent_hooks("claude"),
        },
        Check {
            name: "Grok hooks",
            result: check_agent_hooks("grok"),
        },
        Check {
            name: "Cursor hooks",
            result: check_agent_hooks("cursor"),
        },
        Check {
            name: "Codex hooks",
            result: check_agent_hooks("codex"),
        },
        Check {
            name: "Gemini hooks",
            result: check_agent_hooks("gemini"),
        },
        Check {
            name: "Windsurf Cascade hooks",
            result: check_agent_hooks("windsurf"),
        },
        Check {
            name: "OpenCode hooks",
            result: check_agent_hooks("opencode"),
        },
        Check {
            name: "Cline hooks",
            result: check_agent_hooks("cline"),
        },
    ];

    let mut pass_count: u32 = 0;
    let mut warn_count: u32 = 0;
    let mut fail_count: u32 = 0;

    for check in &checks {
        match &check.result {
            CheckResult::Pass(_) => pass_count += 1,
            CheckResult::Warn(_) => warn_count += 1,
            CheckResult::Fail(_) => fail_count += 1,
        }
    }

    #[allow(clippy::print_stdout)]
    {
        println!("Sanctum Doctor");
        println!("==============");
        println!();
        for check in &checks {
            println!("  {} {}: {}", check.label(), check.name, check.detail());
        }
        println!();
        println!("Summary: {pass_count} pass, {warn_count} warn, {fail_count} fail");
    }

    if fail_count > 0 {
        Err(CliError::DoctorFailures(fail_count))
    } else {
        Ok(())
    }
}

/// Check whether the `sanctum` binary is on `PATH`.
fn check_sanctum_binary() -> CheckResult {
    crate::commands::find_in_path("sanctum").map_or_else(
        || CheckResult::Fail("not found on PATH".to_string()),
        |path| CheckResult::Pass(path.display().to_string()),
    )
}

/// Check whether the `sanctum-daemon` binary is on `PATH`.
fn check_daemon_binary() -> CheckResult {
    crate::commands::find_in_path("sanctum-daemon").map_or_else(
        || CheckResult::Fail("not found on PATH".to_string()),
        |path| CheckResult::Pass(path.display().to_string()),
    )
}

/// Check whether the daemon is reachable via IPC.
fn check_daemon_reachable() -> CheckResult {
    match ipc_client::send_command(&IpcCommand::Status) {
        Ok(_) => CheckResult::Pass("running".to_string()),
        Err(CliError::DaemonNotRunning) => CheckResult::Fail("not running".to_string()),
        Err(e) => CheckResult::Fail(format!("{e}")),
    }
}

/// Check effective configuration (global + local + managed) including CEL and regex validation.
fn check_config(config: Result<policy_loader::ResolvedConfig, String>) -> CheckResult {
    match config {
        Ok(resolved) => {
            let semantic_errors = resolved.config.validate_semantics();
            if !semantic_errors.is_empty() {
                return CheckResult::Fail(format!(
                    "semantic validation error: {}",
                    semantic_errors.join("; ")
                ));
            }
            let cel_errors = policy_engine::validate_all_cel_rules(&resolved.config);
            if !cel_errors.is_empty() {
                return CheckResult::Fail(format!("CEL rule errors: {}", cel_errors.join("; ")));
            }
            let layers_summary = resolved
                .layers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" -> ");
            if resolved.layers.is_empty() {
                CheckResult::Warn("no config file found (using built-in defaults)".to_string())
            } else if !resolved.floor_clamps.is_empty() {
                CheckResult::Warn(format!(
                    "{layers_summary} (with {} local security-floor clamp(s))",
                    resolved.floor_clamps.len()
                ))
            } else {
                CheckResult::Pass(layers_summary)
            }
        }
        Err(e) => CheckResult::Fail(format!("configuration error: {e}")),
    }
}

/// Check whether the proxy CA certificate and key are installed with safe permissions.
fn check_proxy_ca(paths: &WellKnownPaths) -> CheckResult {
    let cert_path = sanctum_proxy::ca::default_cert_path(&paths.data_dir);
    let key_path = sanctum_proxy::ca::default_key_path(&paths.data_dir);
    if !cert_path.exists() || !key_path.exists() {
        return CheckResult::Warn(
            "not installed (optional — run `sanctum proxy install-ca` for TLS MITM budget proxy)"
                .to_string(),
        );
    }
    match sanctum_proxy::ca::load_ca(&cert_path, &key_path) {
        Ok(_) => CheckResult::Pass(cert_path.display().to_string()),
        Err(e) => CheckResult::Fail(format!("CA load failed: {e}")),
    }
}

/// Check whether the data and quarantine directories exist.
fn check_data_dirs(paths: &WellKnownPaths) -> CheckResult {
    let data_exists = paths.data_dir.exists();
    let quarantine_exists = paths.quarantine_dir.exists();

    if data_exists && quarantine_exists {
        CheckResult::Pass(paths.data_dir.display().to_string())
    } else {
        CheckResult::Warn("not yet created (will be created on first event)".to_string())
    }
}

/// Check whether Python 3 is available.
fn check_python() -> CheckResult {
    match std::process::Command::new("python3")
        .arg("--version")
        .output()
    {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            // `python3 --version` outputs "Python 3.x.y" — strip the prefix.
            let version = version
                .strip_prefix("Python ")
                .unwrap_or(&version)
                .to_string();
            CheckResult::Pass(version)
        }
        _ => CheckResult::Warn("not installed (optional for .pth analysis)".to_string()),
    }
}

/// Check whether `nono` sandbox is available and its kernel backend is ready.
fn check_nono() -> CheckResult {
    crate::commands::find_in_path("nono").map_or_else(
        || {
            CheckResult::Warn(
                "not installed (optional \u{2014} provides kernel-enforced filesystem sandboxing for `sanctum run --sandbox`). \
                 Install via `brew install nono` (macOS) or https://nono.sh, then run `nono setup --check-only`"
                    .to_string(),
            )
        },
        |path| {
            let version = std::process::Command::new(&path)
                .arg("--version")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|v| !v.is_empty());

            let setup_ok = std::process::Command::new(&path)
                .args(["setup", "--check-only", "--silent"])
                .stdin(std::process::Stdio::null())
                .output()
                .is_ok_and(|o| o.status.success());

            if setup_ok {
                let userns_note = if cfg!(target_os = "linux")
                    && std::fs::read_to_string(
                        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                    )
                    .is_ok_and(|v| v.trim() == "1")
                {
                    "; AppArmor restricts unprivileged userns — sandboxed MITM proxy needs a nono userns profile (https://nono.sh/docs/cli/features/namespace-isolation)"
                } else {
                    ""
                };
                version.map_or_else(
                    || {
                        CheckResult::Pass(format!(
                            "{} (sandbox ready{userns_note})",
                            path.display()
                        ))
                    },
                    |v| {
                        CheckResult::Pass(format!(
                            "{v} ({}, sandbox ready{userns_note})",
                            path.display()
                        ))
                    },
                )
            } else {
                let label = version.unwrap_or_else(|| path.display().to_string());
                CheckResult::Warn(format!(
                    "{label} found at {}, but `nono setup --check-only` did not pass — run `nono setup --check-only` to diagnose kernel sandbox support",
                    path.display()
                ))
            }
        },
    )
}

/// Check whether npm `ignore-scripts` is enabled.
fn check_npm_ignore_scripts() -> CheckResult {
    match std::process::Command::new("npm")
        .args(["config", "get", "ignore-scripts"])
        .output()
    {
        Ok(output) if output.status.success() => {
            let value = String::from_utf8_lossy(&output.stdout)
                .trim()
                .to_lowercase();
            if value == "true" {
                CheckResult::Pass("enabled".to_string())
            } else {
                CheckResult::Warn(
                    "npm lifecycle scripts are enabled \u{2014} packages can execute \
                     arbitrary code during install. Run: npm config set ignore-scripts true"
                        .to_string(),
                )
            }
        }
        _ => CheckResult::Warn("npm not found (skipped)".to_string()),
    }
}

/// Check whether Node.js is available.
fn check_node() -> CheckResult {
    match std::process::Command::new("node").arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let version = version.strip_prefix('v').unwrap_or(&version).to_string();
            CheckResult::Pass(version)
        }
        _ => CheckResult::Warn(
            "not installed (optional for npm/Node.js project analysis)".to_string(),
        ),
    }
}

fn check_agent_hooks(client: &str) -> CheckResult {
    let registered = match client {
        "opencode" => super::agent_adapters::opencode_installed(),
        "cline" => super::agent_adapters::cline_installed(),
        _ => super::hooks::registration_present(client),
    };
    if registered {
        CheckResult::Pass(
            "hook definitions present (client enablement requires a live check)".to_owned(),
        )
    } else {
        CheckResult::Warn(format!(
            "missing or outdated hook definitions — run: sanctum hooks install {client}"
        ))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn check_result_display() {
        let pass = Check {
            name: "test check",
            result: CheckResult::Pass("all good".to_string()),
        };
        assert_eq!(pass.label(), "[PASS]");
        assert_eq!(pass.detail(), "all good");

        let warn = Check {
            name: "warn check",
            result: CheckResult::Warn("something off".to_string()),
        };
        assert_eq!(warn.label(), "[WARN]");
        assert_eq!(warn.detail(), "something off");

        let fail = Check {
            name: "fail check",
            result: CheckResult::Fail("broken".to_string()),
        };
        assert_eq!(fail.label(), "[FAIL]");
        assert_eq!(fail.detail(), "broken");
    }

    #[test]
    fn check_config_with_valid_tempdir_config() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let config_file = dir.path().join("config.toml");
        std::fs::write(&config_file, "[sentinel]\nwatch_pth = true\n").expect("write config");

        let result = check_config(policy_loader::load_effective_config_from(
            None,
            Some(&config_file),
            None,
            Some(dir.path()),
        ));
        assert!(
            matches!(&result, CheckResult::Pass(p) if p.contains("config.toml")),
            "expected Pass containing config.toml, got {result:?}"
        );
    }

    #[test]
    fn check_nono_returns_warn_or_pass() {
        // nono may or may not be installed; either way it should not panic
        let result = check_nono();
        match &result {
            CheckResult::Pass(p) => assert!(!p.is_empty(), "pass should have a path"),
            CheckResult::Warn(w) => {
                assert!(
                    w.contains("nono.sh") || w.contains("nono setup --check-only"),
                    "warn should contain nono guidance, got: {w}"
                );
            }
            CheckResult::Fail(_) => panic!("nono check should never fail"),
        }
    }

    #[test]
    fn check_npm_ignore_scripts_returns_warn_or_pass() {
        // npm may or may not be installed; either way it should not panic
        let result = check_npm_ignore_scripts();
        match &result {
            CheckResult::Pass(p) => assert_eq!(p, "enabled"),
            CheckResult::Warn(w) => {
                // Either npm not found or scripts are enabled
                assert!(
                    w.contains("npm") || w.contains("lifecycle"),
                    "warn should mention npm, got: {w}"
                );
            }
            CheckResult::Fail(_) => panic!("npm check should never fail"),
        }
    }

    #[test]
    fn check_node_returns_warn_or_pass() {
        let result = check_node();
        match &result {
            CheckResult::Pass(v) => {
                // Should not have the 'v' prefix
                assert!(
                    !v.starts_with('v'),
                    "version should not start with 'v', got: {v}"
                );
            }
            CheckResult::Warn(w) => {
                assert!(
                    w.contains("not installed"),
                    "warn should say not installed, got: {w}"
                );
            }
            CheckResult::Fail(_) => panic!("node check should never fail"),
        }
    }

    #[test]
    fn check_data_dirs_missing() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let paths = WellKnownPaths {
            ssh_dir: dir.path().join(".ssh"),
            data_dir: dir.path().join("nonexistent_data"),
            config_dir: dir.path().to_path_buf(),
            quarantine_dir: dir.path().join("nonexistent_quarantine"),
            log_dir: dir.path().join("logs"),
            pid_file: dir.path().join("sanctum.pid"),
            socket_path: dir.path().join("sanctum.sock"),
        };

        let result = check_data_dirs(&paths);
        assert!(
            matches!(result, CheckResult::Warn(_)),
            "expected Warn for missing dirs, got {result:?}"
        );
    }
}

//! `sanctum doctor` — Validate Sanctum installation health.

use sanctum_types::config::SanctumConfig;
use sanctum_types::errors::CliError;
use sanctum_types::ipc::IpcCommand;
use sanctum_types::paths::WellKnownPaths;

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
            result: check_config(&paths),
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
            name: "Claude hooks",
            result: check_claude_hooks(),
        },
        Check {
            name: "Grok hooks",
            result: check_agent_hooks(".grok/hooks/sanctum.json", "sanctum hooks install grok"),
        },
        Check {
            name: "Cursor hooks",
            result: check_agent_hooks(".cursor/hooks.json", "sanctum hooks install cursor"),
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
    match std::process::Command::new("which").arg("sanctum").output() {
        Ok(output) if output.status.success() => {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            CheckResult::Pass(path)
        }
        _ => CheckResult::Fail("not found on PATH".to_string()),
    }
}

/// Check whether the `sanctum-daemon` binary is on `PATH`.
fn check_daemon_binary() -> CheckResult {
    match std::process::Command::new("which")
        .arg("sanctum-daemon")
        .output()
    {
        Ok(output) if output.status.success() => {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            CheckResult::Pass(path)
        }
        _ => CheckResult::Fail("not found on PATH".to_string()),
    }
}

/// Check whether the daemon is reachable via IPC.
fn check_daemon_reachable() -> CheckResult {
    match ipc_client::send_command(&IpcCommand::Status) {
        Ok(_) => CheckResult::Pass("running".to_string()),
        Err(CliError::DaemonNotRunning) => CheckResult::Fail("not running".to_string()),
        Err(e) => CheckResult::Fail(format!("{e}")),
    }
}

/// Check for a valid configuration file.
fn check_config(paths: &WellKnownPaths) -> CheckResult {
    // One resolver decides where the global config lives, so a config this
    // check calls healthy is the same file the hooks read.
    let global_config = paths.global_config_path();
    let config_path = global_config.exists().then_some(global_config);

    let Some(path) = config_path else {
        return CheckResult::Warn("no config file found (using defaults)".to_string());
    };

    match std::fs::read_to_string(&path) {
        Ok(contents) => match toml::from_str::<SanctumConfig>(&contents) {
            Ok(_) => CheckResult::Pass(path.display().to_string()),
            Err(e) => CheckResult::Fail(format!("parse error in {}: {e}", path.display())),
        },
        Err(e) => CheckResult::Fail(format!("cannot read {}: {e}", path.display())),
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

/// Check whether `nono` sandbox is available.
fn check_nono() -> CheckResult {
    match std::process::Command::new("which").arg("nono").output() {
        Ok(output) if output.status.success() => {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            CheckResult::Pass(path)
        }
        _ => CheckResult::Warn(
            "not installed (optional \u{2014} provides filesystem sandboxing). \
             See: https://nono.sh"
                .to_string(),
        ),
    }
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

/// Check whether Claude Code hooks reference Sanctum.
fn check_claude_hooks() -> CheckResult {
    let settings_path = match std::env::var_os("HOME") {
        Some(home) => std::path::PathBuf::from(home).join(".claude/settings.json"),
        None => return CheckResult::Warn("cannot determine HOME directory".to_string()),
    };

    if !settings_path.exists() {
        return CheckResult::Warn("not installed (~/.claude/settings.json not found)".to_string());
    }

    std::fs::read_to_string(&settings_path).map_or_else(
        |_| CheckResult::Warn("cannot read ~/.claude/settings.json".to_string()),
        |contents| {
            if contents.contains("sanctum") {
                CheckResult::Pass("installed".to_string())
            } else {
                CheckResult::Warn(
                    "not installed (settings.json exists but does not reference sanctum)"
                        .to_string(),
                )
            }
        },
    )
}

/// Check that an agent's hook file exists and invokes Sanctum.
///
/// Every agent on the machine needs its own hook registration: an installation
/// that covers only Claude Code leaves Grok and Cursor running unguarded on the
/// same repositories, which is exactly the gap this check makes visible.
fn check_agent_hooks(relative_path: &str, install_hint: &str) -> CheckResult {
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
        return CheckResult::Warn("cannot determine HOME directory".to_string());
    };
    let path = home.join(relative_path);

    if !path.exists() {
        return CheckResult::Warn(format!("not installed — run: {install_hint}"));
    }

    std::fs::read_to_string(&path).map_or_else(
        |_| CheckResult::Warn(format!("cannot read ~/{relative_path}")),
        |contents| {
            if contents.contains("sanctum hook") {
                CheckResult::Pass("installed".to_string())
            } else {
                CheckResult::Warn(format!(
                    "~/{relative_path} exists but does not reference sanctum — run: {install_hint}"
                ))
            }
        },
    )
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

        let paths = WellKnownPaths {
            ssh_dir: dir.path().join(".ssh"),
            data_dir: dir.path().to_path_buf(),
            config_dir: dir.path().to_path_buf(),
            quarantine_dir: dir.path().join("quarantine"),
            log_dir: dir.path().join("logs"),
            pid_file: dir.path().join("sanctum.pid"),
            socket_path: dir.path().join("sanctum.sock"),
        };

        let result = check_config(&paths);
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
                    w.contains("nono.sh"),
                    "warn should contain URL reference, got: {w}"
                );
                assert!(
                    w.contains("filesystem sandboxing"),
                    "warn should explain purpose, got: {w}"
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

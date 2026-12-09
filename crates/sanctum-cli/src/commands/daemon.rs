//! `sanctum daemon` — Daemon management (start/stop/restart).

use sanctum_types::errors::CliError;
use sanctum_types::paths::WellKnownPaths;

use crate::ipc_client::{self, IpcCommand, IpcResponse};
use crate::DaemonAction;

/// Run the daemon command.
pub fn run(action: &DaemonAction) -> Result<(), CliError> {
    match action {
        DaemonAction::Start => start_daemon(),
        DaemonAction::Stop => stop_daemon(),
        DaemonAction::Restart => {
            let _ = stop_daemon();
            wait_for_shutdown();
            start_daemon()
        }
        DaemonAction::Status => crate::commands::status::run(),
        DaemonAction::Reload => reload_daemon(),
        DaemonAction::InstallService => install_service(),
        DaemonAction::UninstallService => uninstall_service(),
    }
}

/// Poll until the daemon socket disappears, up to 2 seconds (20 x 100 ms).
fn wait_for_shutdown() {
    let paths = WellKnownPaths::default();
    for _ in 0..20 {
        let endpoint = paths.ipc_endpoint();
        let endpoint_gone = endpoint.as_unix_path().map_or_else(
            || ipc_client::send_command(&IpcCommand::Status).is_err(),
            |path| !path.exists(),
        );
        if endpoint_gone && !paths.pid_file.exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // Timed out — proceed to start anyway; start_daemon will handle stale sockets.
}

#[cfg(windows)]
fn install_service() -> Result<(), CliError> {
    let daemon = std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.parent()
                .map(|parent| parent.join("sanctum-daemon.exe"))
        })
        .unwrap_or_else(|| std::path::PathBuf::from("sanctum-daemon.exe"));
    let bin_path = format!("\"{}\" start", daemon.display());
    let status = std::process::Command::new("sc.exe")
        .args([
            "create",
            "Sanctum",
            "binPath=",
            &bin_path,
            "start=",
            "auto",
            "DisplayName=",
            "Sanctum Developer Security Daemon",
        ])
        .status()
        .map_err(CliError::Io)?;
    if status.success() {
        #[allow(clippy::print_stdout)]
        {
            println!("Sanctum Windows service installed.");
        }
        Ok(())
    } else {
        Err(CliError::CommandFailed(format!(
            "sc.exe create failed with status {status}"
        )))
    }
}

#[cfg(not(windows))]
fn install_service() -> Result<(), CliError> {
    Err(CliError::PreviewFeature(
        "Windows service installation is only available on Windows".to_owned(),
    ))
}

#[cfg(windows)]
fn uninstall_service() -> Result<(), CliError> {
    let status = std::process::Command::new("sc.exe")
        .args(["delete", "Sanctum"])
        .status()
        .map_err(CliError::Io)?;
    if status.success() {
        #[allow(clippy::print_stdout)]
        {
            println!("Sanctum Windows service uninstalled.");
        }
        Ok(())
    } else {
        Err(CliError::CommandFailed(format!(
            "sc.exe delete failed with status {status}"
        )))
    }
}

#[cfg(not(windows))]
fn uninstall_service() -> Result<(), CliError> {
    Err(CliError::PreviewFeature(
        "Windows service uninstallation is only available on Windows".to_owned(),
    ))
}

fn reload_daemon() -> Result<(), CliError> {
    match ipc_client::send_command(&IpcCommand::ReloadConfig)? {
        IpcResponse::Ok { message } => {
            #[allow(clippy::print_stdout)]
            {
                println!("Daemon reloaded: {message}");
            }
            Ok(())
        }
        IpcResponse::Error { message } => Err(CliError::DaemonError(message)),
        _ => Err(CliError::DaemonError(
            "unexpected response from daemon".to_string(),
        )),
    }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        matches!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), None),
            Ok(()) | Err(nix::errno::Errno::EPERM)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn start_daemon() -> Result<(), CliError> {
    let paths = WellKnownPaths::default();

    // Check if already running via IPC
    if let Ok(IpcResponse::Status { .. }) = ipc_client::send_command(&IpcCommand::Status) {
        #[allow(clippy::print_stdout)]
        {
            println!("Daemon is already running.");
        }
        return Ok(());
    }
    // Check PID file before unlinking any socket so transient IPC errors never
    // destroy a live daemon's socket.
    if let Ok(Some(pid)) = read_pid_file(&paths) {
        if is_pid_alive(pid) {
            return Err(CliError::CommandFailed(format!(
                "daemon appears to be running (PID {pid}) but did not answer IPC status"
            )));
        }
    }
    if paths.socket_path.exists() {
        // Verified stale socket — clean it up
        let _ = std::fs::remove_file(&paths.socket_path);
    }

    // Spawn the daemon as a background process
    let daemon = super::daemon_binary().ok_or_else(|| {
        CliError::CommandFailed("could not locate the installed sanctum-daemon binary".to_owned())
    })?;
    let daemon_result = std::process::Command::new(daemon)
        .arg("start")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();

    match daemon_result {
        Ok(mut child) => {
            // Poll up to 2s for either immediate crash or live IPC readiness.
            for _ in 0..20 {
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(CliError::CommandFailed(format!(
                        "sanctum-daemon exited immediately with status {status}. Check config with `sanctum config validate`."
                    )));
                }
                if ipc_client::send_command(&IpcCommand::Status).is_ok() {
                    #[allow(clippy::print_stdout)]
                    {
                        println!("Daemon started.");
                    }
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(CliError::CommandFailed(format!(
                    "sanctum-daemon exited during startup with status {status}."
                )));
            }
            #[allow(clippy::print_stdout)]
            {
                println!("Daemon started (socket not yet available — may take a moment).");
            }
            Ok(())
        }
        Err(e) => Err(CliError::CommandFailed(format!(
            "failed to start daemon: {e}. Is sanctum-daemon in your PATH?"
        ))),
    }
}

fn stop_daemon() -> Result<(), CliError> {
    let paths = WellKnownPaths::default();

    let endpoint_absent = paths
        .ipc_endpoint()
        .as_unix_path()
        .is_some_and(|path| !path.exists());
    if endpoint_absent {
        if stop_daemon_from_pid_file(&paths)? {
            return Ok(());
        }

        #[allow(clippy::print_stdout)]
        {
            println!("No daemon is running.");
        }
        return Ok(());
    }

    // Try graceful shutdown via IPC
    if let Ok(IpcResponse::Ok { message }) = ipc_client::send_command(&IpcCommand::Shutdown) {
        #[allow(clippy::print_stdout)]
        {
            println!("Daemon stopping: {message}");
        }
    } else {
        // Fallback: send SIGTERM via PID file
        if stop_daemon_from_pid_file(&paths)? {
            return Ok(());
        }
        #[allow(clippy::print_stdout)]
        {
            println!("No daemon is running.");
        }
    }

    Ok(())
}

fn stop_daemon_from_pid_file(paths: &WellKnownPaths) -> Result<bool, CliError> {
    let Some(pid) = read_pid_file(paths)? else {
        return Ok(false);
    };
    terminate_daemon_process(pid)?;
    #[allow(clippy::print_stdout)]
    {
        println!("Sent stop request to daemon (PID {pid}).");
    }
    Ok(true)
}

fn read_pid_file(paths: &WellKnownPaths) -> Result<Option<u32>, CliError> {
    if !paths.pid_file.exists() {
        return Ok(None);
    }

    let pid_str = match std::fs::read_to_string(&paths.pid_file) {
        Ok(pid_str) => pid_str,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CliError::Io(e)),
    };
    let trimmed = pid_str.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let pid = trimmed.parse::<u32>().map_err(|e| {
        CliError::InvalidArgs(format!(
            "invalid daemon PID file {}: {e}",
            paths.pid_file.display()
        ))
    })?;
    Ok(Some(pid))
}

#[cfg(unix)]
fn terminate_daemon_process(pid: u32) -> Result<(), CliError> {
    if pid == 0 {
        return Err(CliError::InvalidArgs(
            "refusing to signal PID 0".to_string(),
        ));
    }
    let raw_pid = i32::try_from(pid)
        .map_err(|_| CliError::InvalidArgs(format!("PID {pid} exceeds i32::MAX")))?;
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(raw_pid),
        nix::sys::signal::Signal::SIGTERM,
    )
    .map_err(|e| CliError::CommandFailed(format!("failed to send SIGTERM to PID {pid}: {e}")))
}

#[cfg(windows)]
fn terminate_daemon_process(pid: u32) -> Result<(), CliError> {
    let status = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T"])
        .status()
        .map_err(|e| {
            CliError::CommandFailed(format!("failed to run taskkill for PID {pid}: {e}"))
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(CliError::CommandFailed(format!(
            "taskkill failed for PID {pid} with status {status}"
        )))
    }
}

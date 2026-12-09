//! `sanctum proxy` — transparent TLS MITM and HTTP gateway proxy management.
//!
//! Subcommands:
//! - `start`       — Start the proxy server (transparent TLS MITM + optional HTTP gateway)
//! - `stop`        — Stop the running proxy server via its PID file
//! - `status`      — Show live proxy status, listening port, mode, and CA certificate info
//! - `install-ca`  — Generate and save the Name-Constrained CA certificate & key
//! - `trust`       — Add the CA certificate to the system trust store
//! - `untrust`     — Remove the CA certificate from the system trust store

use std::io::Write;
use std::path::{Path, PathBuf};

use sanctum_proxy::ca;
use sanctum_proxy::DaemonIpcSync;
use sanctum_types::config::ProxyMode;
use sanctum_types::errors::CliError;
use sanctum_types::ipc::{read_frame, write_frame};
use sanctum_types::ipc_transport::{connect_async, IpcEndpoint, IpcListener};
use sanctum_types::paths::WellKnownPaths;
use sanctum_types::policy_loader;

use crate::ProxyCliAction;

/// Default proxy PID filename inside `data_dir`.
const PROXY_PID_FILE: &str = "proxy.pid";

/// RAII guard that removes the proxy PID file when the proxy exits.
struct ProxyPidGuard {
    path: PathBuf,
    _lock: std::fs::File,
}

impl ProxyPidGuard {
    fn create(data_dir: &Path) -> Result<Self, CliError> {
        std::fs::create_dir_all(data_dir)?;
        sanctum_types::fs_safety::ensure_secure_dir(data_dir)?;
        let path = data_dir.join(PROXY_PID_FILE);
        let lock = sanctum_types::fs_safety::safe_append_open(&data_dir.join("proxy.lock"))?;
        lock.try_lock().map_err(|e| {
            CliError::CommandFailed(format!("cannot acquire proxy instance lock: {e}"))
        })?;
        let pid_str = format!("{}\n", std::process::id());
        sanctum_types::fs_safety::write_private_file(&path, pid_str.as_bytes(), 0o600)?;
        Ok(Self { path, _lock: lock })
    }
}

impl Drop for ProxyPidGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.path.with_file_name("proxy-control.sock"));
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Write informational output to stderr.
fn write_info(msg: &str) -> Result<(), CliError> {
    writeln!(std::io::stderr(), "{msg}").map_err(CliError::Io)
}

/// Write primary output to stdout.
fn write_stdout(msg: &str) -> Result<(), CliError> {
    writeln!(std::io::stdout(), "{msg}").map_err(CliError::Io)
}

/// Run the proxy command.
pub fn run(action: &ProxyCliAction) -> Result<(), CliError> {
    match action {
        ProxyCliAction::Start { port } => cmd_start(*port),
        ProxyCliAction::Stop => cmd_stop(),
        ProxyCliAction::Status => cmd_status(),
        ProxyCliAction::InstallCa => cmd_install_ca(),
        ProxyCliAction::Trust => cmd_trust(),
        ProxyCliAction::Untrust => cmd_untrust(),
    }
}

/// Start the proxy server (wired with real CA for TLS MITM + daemon IPC budget sync).
fn cmd_start(port_override: Option<u16>) -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    let resolved = policy_loader::load_effective_config()
        .map_err(|e| CliError::CommandFailed(format!("failed to load config: {e}")))?;
    let config = resolved.config;

    let listen_port = port_override.unwrap_or(config.proxy.listen_port);
    let mode = config.proxy.mode;
    let key_path = ca::default_key_path(&paths.data_dir);
    let cert_path = ca::default_cert_path(&paths.data_dir);

    let needs_ca = matches!(mode, ProxyMode::Mitm | ProxyMode::Both);
    if needs_ca && (!key_path.exists() || !cert_path.exists()) {
        write_info("CA certificate not found. Run `sanctum proxy install-ca` first.")?;
        return Err(CliError::InvalidArgs(
            "CA not installed -- run `sanctum proxy install-ca`".to_string(),
        ));
    }

    let _pid_guard = ProxyPidGuard::create(&paths.data_dir)?;

    let addr = format!("127.0.0.1:{listen_port}");
    write_info(&format!("Starting Sanctum proxy ({mode:?}) on {addr}..."))?;
    match mode {
        ProxyMode::Mitm => {
            write_info(&format!(
                "Set HTTPS_PROXY=http://{addr} and NODE_EXTRA_CA_CERTS={} in your tools.",
                cert_path.display()
            ))?;
        }
        ProxyMode::Gateway => {
            write_info(&format!(
                "Point OPENAI_BASE_URL=http://{addr}/openai or ANTHROPIC_BASE_URL=http://{addr}/anthropic."
            ))?;
        }
        ProxyMode::Both => {
            write_info(&format!(
                "MITM mode: HTTPS_PROXY=http://{addr} (CA: {})",
                cert_path.display()
            ))?;
            write_info(&format!(
                "Gateway mode: http://{addr}/openai, /anthropic, /google, /v1/..."
            ))?;
        }
    }

    let rt = tokio::runtime::Runtime::new().map_err(CliError::Io)?;
    rt.block_on(async { run_proxy_server(&addr, &paths, &config, needs_ca).await })
}

/// Run the proxy server (async entry point).
async fn run_proxy_server(
    addr: &str,
    paths: &WellKnownPaths,
    config: &sanctum_types::config::SanctumConfig,
    needs_ca: bool,
) -> Result<(), CliError> {
    let key_path = ca::default_key_path(&paths.data_dir);
    let cert_path = ca::default_cert_path(&paths.data_dir);
    let budget_state_path = paths.data_dir.join("budget_state.json");

    let tracker =
        match sanctum_budget::BudgetTracker::load_from_file(&budget_state_path, &config.budgets) {
            Ok(tracker) => tracker,
            Err(sanctum_budget::BudgetError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                sanctum_budget::BudgetTracker::new(&config.budgets)
            }
            Err(e) => {
                return Err(CliError::CommandFailed(format!(
                    "cannot load budget state at {}: {e}",
                    budget_state_path.display()
                )))
            }
        };

    let mut server = if needs_ca {
        let ca_identity = ca::load_ca(&cert_path, &key_path)
            .map_err(|e| CliError::CommandFailed(format!("failed to load CA: {e}")))?;
        sanctum_proxy::ProxyServer::bind_with_ca(
            addr,
            tracker,
            config.budgets.clone(),
            config.proxy.clone(),
            ca_identity,
        )
        .await
        .map_err(|e| CliError::CommandFailed(format!("failed to start proxy: {e}")))?
    } else {
        sanctum_proxy::ProxyServer::bind(
            addr,
            tracker,
            config.budgets.clone(),
            config.proxy.clone(),
        )
        .await
        .map_err(|e| CliError::CommandFailed(format!("failed to start proxy: {e}")))?
    };

    // Wire live daemon IPC budget synchronization + local atomic fallback persistence.
    let ipc_sync = DaemonIpcSync::new(paths.ipc_endpoint(), Some(paths.data_dir.clone()));
    server = server
        .with_policy(config)
        .map_err(|e| CliError::CommandFailed(format!("invalid proxy policy: {e}")))?
        .with_daemon_sync(ipc_sync)
        .with_state_file(budget_state_path);

    let control = IpcListener::bind(&control_endpoint(&paths.data_dir))?;
    let live_addr = server
        .local_addr()
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;
    let status = serde_json::to_vec(&(config.proxy.mode, live_addr))
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;
    let policy = serde_json::to_vec(&(live_addr, policy_digest(config)?))
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;
    server
        .run_until(async {
            tokio::select! {
                () = wait_shutdown_signal() => {}
                () = wait_stop_request(&control, &status, &policy) => {}
            }
        })
        .await
        .map_err(|e| CliError::CommandFailed(format!("proxy server error: {e}")))
}

fn control_endpoint(data_dir: &Path) -> IpcEndpoint {
    IpcEndpoint::platform_default(&data_dir.join("proxy-control.sock"))
}

async fn wait_stop_request(control: &IpcListener, status: &[u8], policy: &[u8]) {
    let policy_request = format!("policy {}", std::process::id());
    let status_request = format!("status {}", std::process::id());
    let expected = format!("stop {}", std::process::id());
    loop {
        match control.accept().await {
            Ok(mut stream) => {
                let message = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    read_frame(&mut stream),
                )
                .await;
                if let Ok(Ok(bytes)) = message {
                    if bytes == expected.as_bytes() {
                        let _ = write_frame(&mut stream, b"stopping").await;
                        return;
                    }
                    if bytes == policy_request.as_bytes() {
                        let _ = write_frame(&mut stream, policy).await;
                    } else if bytes == status_request.as_bytes() {
                        let _ = write_frame(&mut stream, status).await;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(%e, "proxy control connection failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Stop the running proxy via its PID file.
fn cmd_stop() -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    cmd_stop_in(&paths.data_dir)
}

fn cmd_stop_in(data_dir: &Path) -> Result<(), CliError> {
    let pid_path = data_dir.join(PROXY_PID_FILE);
    let Some(pid) = read_pid(&pid_path) else {
        write_info("No running proxy found (no PID file).")?;
        return Err(CliError::CommandFailed("proxy is not running".to_string()));
    };

    if control_request(data_dir, &format!("stop {pid}"))? != b"stopping" {
        return Err(CliError::CommandFailed(
            "unexpected proxy control response".to_owned(),
        ));
    }
    // The server gives in-flight accounting and writes five seconds to finish.
    for _ in 0..70 {
        if read_pid(&pid_path) != Some(pid) {
            return write_stdout(&format!("Stopped Sanctum proxy (PID {pid})."));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(CliError::CommandFailed(
        "proxy has not finished shutting down".to_owned(),
    ))
}

fn control_request(data_dir: &Path, request: &str) -> Result<Vec<u8>, CliError> {
    let endpoint = control_endpoint(data_dir);
    tokio::runtime::Runtime::new()?.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut stream = connect_async(&endpoint).await?;
            write_frame(&mut stream, request.as_bytes()).await?;
            read_frame(&mut stream).await
        })
        .await
        .map_err(|_| CliError::CommandFailed("proxy control request timed out".to_owned()))?
        .map_err(|e| CliError::CommandFailed(format!("cannot reach proxy via {endpoint}: {e}")))
    })
}

fn policy_digest(config: &sanctum_types::config::SanctumConfig) -> Result<String, CliError> {
    use sha2::{Digest, Sha256};
    let mut policy = serde_json::to_value(config).map_err(|e| {
        CliError::CommandFailed(format!("cannot identify effective proxy policy: {e}"))
    })?;
    policy.sort_all_objects();
    Ok(hex::encode(Sha256::digest(policy.to_string().as_bytes())))
}

/// Verify the running proxy owns the endpoint and loaded this checkout's effective policy.
pub(super) fn verify_running_proxy(
    data_dir: &Path,
    config: &sanctum_types::config::SanctumConfig,
) -> Result<(), CliError> {
    let unavailable = || {
        CliError::CommandFailed(
        "Sanctum proxy is unavailable for this policy. Start `sanctum proxy start` from this workspace with the configured port".to_owned()
    )
    };
    let pid = read_pid(&data_dir.join(PROXY_PID_FILE)).ok_or_else(unavailable)?;
    if !proxy_holds_lock(data_dir)? {
        return Err(unavailable());
    }
    let response = control_request(data_dir, &format!("policy {pid}"))?;
    let (addr, digest): (std::net::SocketAddr, String) =
        serde_json::from_slice(&response).map_err(|_| unavailable())?;
    if !addr.ip().is_loopback()
        || addr.port() != config.proxy.listen_port
        || digest != policy_digest(config)?
    {
        return Err(unavailable());
    }
    Ok(())
}

/// Show proxy status (running state, configured mode/port, and CA installation).
fn cmd_status() -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    let key_path = ca::default_key_path(&paths.data_dir);
    let cert_path = ca::default_cert_path(&paths.data_dir);
    let pid_path = paths.data_dir.join(PROXY_PID_FILE);

    write_stdout("Sanctum Proxy Status")?;
    write_stdout("====================")?;
    let mut live = None;
    match read_pid(&pid_path) {
        Some(pid) if proxy_holds_lock(&paths.data_dir)? => {
            let response = control_request(&paths.data_dir, &format!("status {pid}"))?;
            live = Some(
                serde_json::from_slice::<(ProxyMode, std::net::SocketAddr)>(&response)
                    .map_err(|e| CliError::CommandFailed(format!("invalid proxy status: {e}")))?,
            );
            write_stdout(&format!("Proxy process:  running (PID {pid})"))?;
        }
        Some(pid) => write_stdout(&format!("Proxy process:  stopped (stale PID {pid})"))?,
        None => write_stdout("Proxy process:  stopped")?,
    }
    if let Some((mode, addr)) = live {
        write_stdout(&format!("Mode:           {mode:?}"))?;
        write_stdout(&format!("Listen address: {addr}"))?;
    } else {
        let resolved = policy_loader::load_effective_config()
            .map_err(|e| CliError::CommandFailed(format!("failed to load config: {e}")))?;
        write_stdout(&format!(
            "Configured mode: {:?}",
            resolved.config.proxy.mode
        ))?;
        write_stdout(&format!(
            "Configured address: 127.0.0.1:{}",
            resolved.config.proxy.listen_port
        ))?;
    }

    if key_path.exists() && cert_path.exists() {
        write_stdout("CA certificate: installed")?;
        write_stdout(&format!("  Key:  {}", key_path.display()))?;
        write_stdout(&format!("  Cert: {}", cert_path.display()))?;
    } else {
        write_stdout("CA certificate: not installed")?;
        write_stdout("  Run `sanctum proxy install-ca` to generate.")?;
    }

    Ok(())
}

/// Generate and install the CA certificate (respecting configured validity & custom hosts).
fn cmd_install_ca() -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    let config = policy_loader::load_effective_config()
        .map_err(|e| CliError::CommandFailed(format!("failed to load config: {e}")))?
        .config
        .proxy;
    cmd_install_ca_in(&paths.data_dir, &config)
}

fn cmd_install_ca_in(
    data_dir: &Path,
    proxy_config: &sanctum_types::config::ProxyConfig,
) -> Result<(), CliError> {
    let key_path = ca::default_key_path(data_dir);
    let cert_path = ca::default_cert_path(data_dir);
    std::fs::create_dir_all(data_dir)
        .map_err(|e| CliError::CommandFailed(format!("failed to create data directory: {e}")))?;

    sanctum_types::fs_safety::ensure_secure_dir(data_dir)?;
    let install_lock =
        sanctum_types::fs_safety::safe_append_open(&data_dir.join("ca-install.lock"))?;
    install_lock.lock()?;
    if cert_path.try_exists()? || key_path.try_exists()? {
        ca::load_ca(&cert_path, &key_path).map_err(|e| CliError::CommandFailed(format!(
            "existing CA installation requires attention: {e}. Untrust the existing certificate and move both CA files before rotating."
        )))?;
        return write_info("CA already installed. To rotate it, untrust the existing certificate and move both CA files before running install-ca.");
    }

    let extra_domains: Vec<String> = proxy_config.custom_hosts.keys().cloned().collect();
    let ca_identity =
        ca::generate_ca_with_domains(proxy_config.ca_validity_days, &extra_domains)
            .map_err(|e| CliError::CommandFailed(format!("failed to generate CA: {e}")))?;

    ca::write_ca_files(&ca_identity, &cert_path, &key_path)
        .map_err(|e| CliError::CommandFailed(format!("failed to save CA: {e}")))?;

    write_info("Name-Constrained CA certificate generated successfully.")?;
    write_info(&format!("  Key:  {}", key_path.display()))?;
    write_info(&format!("  Cert: {}", cert_path.display()))?;
    write_info(&format!(
        "  Valid for: {} days (constrained to LLM API domains)",
        proxy_config.ca_validity_days
    ))?;
    write_info("")?;
    write_info("Next steps:")?;
    write_info("  1. Trust the CA: `sanctum proxy trust`")?;
    write_info("  2. Start the proxy: `sanctum proxy start`")?;
    write_info(&format!(
        "  3. Set HTTPS_PROXY=http://127.0.0.1:{} in your tools",
        proxy_config.listen_port
    ))?;

    Ok(())
}

/// Add the CA certificate to the system trust store.
fn cmd_trust() -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    let cert_path = ca::default_cert_path(&paths.data_dir);

    if !cert_path.exists() {
        write_info("CA certificate not found. Run `sanctum proxy install-ca` first.")?;
        return Err(CliError::InvalidArgs(
            "CA not installed -- run `sanctum proxy install-ca`".to_string(),
        ));
    }

    ca::load_ca(&cert_path, &ca::default_key_path(&paths.data_dir))
        .map_err(|e| CliError::CommandFailed(format!("cannot trust CA: {e}")))?;
    trust_platform(&cert_path)
}

/// Remove the CA certificate from the system trust store.
fn cmd_untrust() -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    let cert_path = ca::default_cert_path(&paths.data_dir);
    untrust_platform(&cert_path)
}

fn read_pid(path: &Path) -> Option<u32> {
    let content = std::fs::read_to_string(path).ok()?;
    let pid = content.trim().parse::<u32>().ok()?;
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

fn proxy_holds_lock(data_dir: &Path) -> Result<bool, CliError> {
    let file = match sanctum_types::fs_safety::open_regular_file(&data_dir.join("proxy.lock")) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

#[cfg(target_os = "macos")]
fn trust_platform(cert_path: &Path) -> Result<(), CliError> {
    write_info("Adding CA to macOS trust store (may prompt for your password)...")?;
    let output = std::process::Command::new("security")
        .args([
            "add-trusted-cert",
            "-d",
            "-r",
            "trustRoot",
            "-k",
            "/Library/Keychains/System.keychain",
        ])
        .arg(cert_path)
        .output()
        .map_err(CliError::Io)?;

    if output.status.success() {
        write_info("CA certificate added to macOS system trust store.")?;
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CliError::CommandFailed(format!(
            "failed to add CA to trust store: {stderr}"
        )))
    }
}

#[cfg(target_os = "macos")]
fn untrust_platform(cert_path: &Path) -> Result<(), CliError> {
    if !cert_path.exists() {
        return Err(CliError::InvalidArgs(format!(
            "CA certificate not found at {}",
            cert_path.display()
        )));
    }
    write_info("Removing CA from macOS trust store (may prompt for your password)...")?;
    let output = std::process::Command::new("security")
        .args(["remove-trusted-cert", "-d"])
        .arg(cert_path)
        .output()
        .map_err(CliError::Io)?;

    if output.status.success() {
        write_info("CA certificate removed from macOS trust store.")?;
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CliError::CommandFailed(format!(
            "failed to remove CA from trust store: {stderr}"
        )))
    }
}

#[cfg(target_os = "linux")]
fn trust_platform(cert_path: &Path) -> Result<(), CliError> {
    let dest = Path::new("/usr/local/share/ca-certificates/sanctum-ca.crt");
    write_info(&format!(
        "Copying CA to {} (may require sudo)...",
        dest.display()
    ))?;
    std::fs::copy(cert_path, dest).map_err(|e| {
        CliError::CommandFailed(format!(
            "failed to copy CA cert to {}: {e}. Try running with sudo.",
            dest.display()
        ))
    })?;
    let output = std::process::Command::new("update-ca-certificates")
        .output()
        .map_err(CliError::Io)?;
    if output.status.success() {
        write_info("CA certificate added to Linux trust store.")?;
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CliError::CommandFailed(format!(
            "update-ca-certificates failed: {stderr}"
        )))
    }
}

#[cfg(target_os = "linux")]
fn untrust_platform(_cert_path: &Path) -> Result<(), CliError> {
    let dest = Path::new("/usr/local/share/ca-certificates/sanctum-ca.crt");
    if dest.exists() {
        std::fs::remove_file(dest).map_err(|e| {
            CliError::CommandFailed(format!(
                "failed to remove {}: {e}. Try running with sudo.",
                dest.display()
            ))
        })?;
    }
    let output = std::process::Command::new("update-ca-certificates")
        .arg("--fresh")
        .output()
        .map_err(CliError::Io)?;
    if output.status.success() {
        write_info("CA certificate removed from Linux trust store.")?;
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CliError::CommandFailed(format!(
            "update-ca-certificates --fresh failed: {stderr}"
        )))
    }
}

#[cfg(target_os = "windows")]
fn trust_platform(cert_path: &Path) -> Result<(), CliError> {
    write_info("Adding CA to Windows current-user Root trust store...")?;
    let output = std::process::Command::new("certutil")
        .args(["-user", "-addstore", "Root"])
        .arg(cert_path)
        .output()
        .map_err(CliError::Io)?;
    if output.status.success() {
        write_info("CA certificate added to Windows current-user trust store.")?;
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CliError::CommandFailed(format!(
            "certutil failed to add CA to trust store: {stderr}"
        )))
    }
}

#[cfg(target_os = "windows")]
fn untrust_platform(_cert_path: &Path) -> Result<(), CliError> {
    write_info("Removing Sanctum Proxy CA from Windows current-user Root trust store...")?;
    let output = std::process::Command::new("certutil")
        .args(["-user", "-delstore", "Root", "Sanctum Proxy CA"])
        .output()
        .map_err(CliError::Io)?;
    if output.status.success() {
        write_info("CA certificate removed from Windows trust store.")?;
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CliError::CommandFailed(format!(
            "certutil failed to remove CA from trust store: {stderr}"
        )))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn trust_platform(cert_path: &Path) -> Result<(), CliError> {
    write_info("Automatic trust store installation is not supported on this platform.")?;
    write_info(&format!(
        "Manually add {} to your system trust store.",
        cert_path.display()
    ))?;
    Err(CliError::PreviewFeature(
        "trust store installation not supported on this platform".to_string(),
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn untrust_platform(_cert_path: &Path) -> Result<(), CliError> {
    Err(CliError::PreviewFeature(
        "trust store removal not supported on this platform".to_string(),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_stop_when_not_running_returns_error() {
        let temp = tempfile::tempdir().expect("tempdir");
        let result = cmd_stop_in(temp.path());
        assert!(
            result.is_err(),
            "proxy stop should return an error when not running"
        );
    }

    #[test]
    fn test_proxy_status_succeeds() {
        let result = run(&ProxyCliAction::Status);
        assert!(result.is_ok(), "proxy status should succeed");
    }

    #[test]
    fn test_proxy_install_ca_succeeds() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cfg = sanctum_types::config::ProxyConfig::default();
        let result = cmd_install_ca_in(temp.path(), &cfg);
        assert!(result.is_ok(), "install-ca should succeed");

        let key_path = ca::default_key_path(temp.path());
        let cert_path = ca::default_cert_path(temp.path());
        assert!(key_path.exists(), "CA key should exist after install-ca");
        assert!(cert_path.exists(), "CA cert should exist after install-ca");
        let original = std::fs::read(&cert_path).unwrap();
        cmd_install_ca_in(temp.path(), &cfg).unwrap();
        assert_eq!(original, std::fs::read(&cert_path).unwrap());
    }

    #[test]
    fn test_proxy_pid_guard_creates_and_cleans_up() {
        let temp = tempfile::tempdir().expect("tempdir");
        let pid_path = temp.path().join(PROXY_PID_FILE);
        {
            let _guard = ProxyPidGuard::create(temp.path()).expect("create pid guard");
            assert!(ProxyPidGuard::create(temp.path()).is_err());
            assert!(pid_path.exists());
            assert_eq!(read_pid(&pid_path), Some(std::process::id()));
        }
        assert!(!pid_path.exists(), "PID file should be cleaned up on drop");
    }
}

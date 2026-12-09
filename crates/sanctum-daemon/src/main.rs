//! Sanctum daemon entry point.
//!
//! The daemon runs as a background process, handling:
//! - Filesystem watching for `.pth` files
//! - IPC server for CLI communication
//! - Signal handling (SIGTERM, SIGHUP)
//! - PID file management

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sanctum_budget::{BudgetTracker, EnforcementResult, Provider, TokenUsage};
use sanctum_sentinel::credentials::{CredentialEvent, CredentialWatcher};
use sanctum_sentinel::network::{NetworkEvent, NetworkWatcher};
use sanctum_sentinel::pth::quarantine::Quarantine;
use sanctum_sentinel::watcher::{PthWatcher, WatchEvent};
use sanctum_types::config::SanctumConfig;
use sanctum_types::paths::WellKnownPaths;
use tokio::sync::{Mutex, RwLock, Semaphore};

mod audit;
mod config;
mod context;
mod daemon;
mod event_handler;
mod ipc;

use context::EventLoopContext;
use ipc::{
    DummyListItem, IpcCommand, IpcResponse, IpcServer, ProviderBudgetInfo, QuarantineListItem,
    ThreatListItem,
};
use sanctum_types::auth;

fn main() -> ExitCode {
    // Initialise tracing subscriber
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .json()
        .init();

    // Parse CLI args: sanctum-daemon [start|stop|reload]
    let args: Vec<String> = std::env::args().collect();
    let subcommand = args.get(1).map_or("start", String::as_str);

    let paths = WellKnownPaths::default();

    match subcommand {
        "stop" => return handle_stop(&paths),
        "reload" => return handle_reload(&paths),
        "start" => {}
        other => {
            tracing::error!(subcommand = other, "unknown subcommand");
            return ExitCode::FAILURE;
        }
    }

    // === START subcommand ===
    tracing::info!("sanctum-daemon starting");

    let manager = daemon::DaemonManager::new(paths.pid_file.clone());

    // Check for existing daemon
    match manager.check_existing() {
        Ok(Some(pid)) => {
            tracing::error!(pid, "daemon is already running");
            return ExitCode::FAILURE;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(%e, "failed to check existing daemon");
            return ExitCode::FAILURE;
        }
    }

    // Write PID file
    if let Err(e) = manager.write_pid_file() {
        tracing::error!(%e, "failed to write PID file");
        return ExitCode::FAILURE;
    }

    // Load configuration with security floor enforcement
    let config = match config::load_and_resolve() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(%e, "failed to load config");
            return ExitCode::FAILURE;
        }
    };
    let shared_config = Arc::new(RwLock::new(config));

    // Hold ownership until the runtime and its blocking save tasks have exited.
    // Offline proxy requests finish their ledger transactions before startup reads it.
    let _budget_owner = match BudgetTracker::open_owner_lock(
        &paths.data_dir.join("budget_state.json"),
    )
    .and_then(|file| {
        file.lock()?;
        Ok(file)
    }) {
        Ok(file) => file,
        Err(e) => {
            tracing::error!(%e, "cannot take ownership of budget ledger");
            return ExitCode::FAILURE;
        }
    };

    // Build and run the tokio runtime
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(%e, "failed to create tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    let exit = runtime.block_on(async move { run_daemon(shared_config, paths, manager).await });

    tracing::info!("sanctum-daemon exiting");
    exit
}

#[allow(clippy::too_many_lines)]
async fn run_daemon(
    shared_config: Arc<RwLock<SanctumConfig>>,
    paths: WellKnownPaths,
    _manager: daemon::DaemonManager,
) -> ExitCode {
    let start_time = Instant::now();

    let audit_path = paths.data_dir.join("audit.log");

    // Initialise budget tracker from config, loading persisted state if available.
    // Distinguish missing state file (clean first start) from corrupted/unreadable
    // state (log error + emit audit alert instead of silently resetting to $0).
    let budget_state_path = paths.data_dir.join("budget_state.json");
    let budget_tracker = {
        let config_snapshot = shared_config.read().await;
        match BudgetTracker::load_from_file(&budget_state_path, &config_snapshot.budgets) {
            Ok(tracker) => {
                tracing::info!("loaded persisted budget state");
                tracker
            }
            Err(sanctum_budget::BudgetError::Io(ref e))
                if e.kind() == std::io::ErrorKind::NotFound =>
            {
                tracing::debug!("no persisted budget state found, starting fresh");
                BudgetTracker::new(&config_snapshot.budgets)
            }
            Err(e) => {
                tracing::error!(
                    %e,
                    path = %budget_state_path.display(),
                    "failed to load budget state; restore or repair it before restarting"
                );
                let event = sanctum_types::threat::ThreatEvent {
                    timestamp: time::OffsetDateTime::now_utc(),
                    level: sanctum_types::threat::ThreatLevel::Warning,
                    category: sanctum_types::threat::ThreatCategory::BudgetOverrun,
                    description: format!(
                        "Failed to load persisted budget state (possible tampering or corruption): {e}"
                    ),
                    source_path: budget_state_path.clone(),
                    creator_pid: None,
                    creator_exe: None,
                    action_taken: sanctum_types::threat::Action::Alerted,
                };
                audit::append_audit_event(&event, &audit_path);
                return ExitCode::FAILURE;
            }
        }
    };
    let shared_budget = Arc::new(Mutex::new(budget_tracker));
    let dummy_lock = Arc::new(Mutex::new(()));

    // Start IPC server
    let ipc_server = match IpcServer::bind(&paths.socket_path) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(%e, "failed to start IPC server");
            return ExitCode::FAILURE;
        }
    };

    // Generate and write IPC auth token
    let auth_token = match auth::generate_token() {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(%e, "failed to generate auth token");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = auth::write_token(&paths.data_dir, &auth_token) {
        tracing::error!(%e, "failed to write auth token");
        return ExitCode::FAILURE;
    }
    tracing::info!("IPC auth token written");
    let shared_auth_token = Arc::new(auth_token);

    // Shutdown channel for IPC-initiated shutdown (C1)
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::mpsc::channel::<()>(1);

    let (watcher, mut watch_rx) = start_pth_watcher(&shared_config).await;
    let shared_quarantine = Arc::new(Mutex::new(Quarantine::new(paths.quarantine_dir.clone())));
    let (_cred_watcher, mut cred_rx) = start_credential_watcher(&shared_config).await;

    // Start network watcher if configured
    let (net_tx, mut net_rx) = tokio::sync::mpsc::channel::<NetworkEvent>(256);
    let _net_watcher = {
        let net_config_snap = shared_config.read().await.clone();
        if net_config_snap.sentinel.watch_network {
            tracing::info!("starting network watcher");
            Some(NetworkWatcher::start(
                net_config_snap.sentinel.network,
                net_tx,
            ))
        } else {
            tracing::info!("network monitoring disabled (watch_network = false)");
            drop(net_tx);
            None
        }
    };

    // Start npm lifecycle watcher if configured
    let (npm_file_tx, mut npm_file_rx) =
        tokio::sync::mpsc::channel::<sanctum_sentinel::npm::watcher::NpmFileEvent>(256);
    let _npm_watcher = {
        let npm_config_snap = shared_config.read().await.clone();
        if npm_config_snap.sentinel.watch_npm && npm_config_snap.sentinel.npm.watch_lifecycle {
            let project_dirs: Vec<std::path::PathBuf> = npm_config_snap
                .sentinel
                .npm
                .project_dirs
                .iter()
                .map(std::path::PathBuf::from)
                .collect();

            if project_dirs.is_empty() {
                tracing::warn!(
                    "watch_npm enabled but no project_dirs configured in [sentinel.npm]"
                );
                None
            } else {
                let nm_dirs = sanctum_sentinel::npm::watcher::discover_node_modules(&project_dirs);
                if nm_dirs.is_empty() {
                    tracing::warn!("no node_modules directories found in configured project_dirs");
                    None
                } else {
                    tracing::info!(count = nm_dirs.len(), "npm lifecycle monitoring enabled");
                    match sanctum_sentinel::npm::watcher::NpmWatcher::start(&nm_dirs, npm_file_tx) {
                        Ok(w) => {
                            tracing::info!("npm filesystem watcher started");
                            Some(w)
                        }
                        Err(e) => {
                            tracing::error!(%e, "failed to start npm filesystem watcher");
                            None
                        }
                    }
                }
            }
        } else {
            tracing::info!("npm lifecycle monitoring disabled (watch_npm = false)");
            drop(npm_file_tx);
            None
        }
    };

    // Spawn npm debouncer task to handle batching of filesystem events
    {
        let audit_path_npm = audit_path.clone();
        let npm_shared_config = Arc::clone(&shared_config);
        tokio::spawn(async move {
            let mut debouncer = sanctum_sentinel::npm::watcher::NpmDebouncer::new();
            loop {
                // Wait for events or debounce timeout
                let timeout = debouncer
                    .time_until_check()
                    .unwrap_or(Duration::from_secs(1));
                tokio::select! {
                    maybe_event = npm_file_rx.recv() => {
                        if let Some(event) = maybe_event {
                            debouncer.record_event(event.package_dir);
                        } else {
                            // Channel closed -- scan any remaining and exit
                            if debouncer.has_pending() {
                                let dirs: Vec<std::path::PathBuf> =
                                    debouncer.drain().into_iter().collect();
                                let audit_p = audit_path_npm.clone();
                                let allowlist = npm_shared_config
                                    .read()
                                    .await
                                    .sentinel
                                    .npm
                                    .allowlist
                                    .clone();
                                let handle = tokio::task::spawn_blocking(move || {
                                    event_handler::handle_npm_scan_results(&dirs, &audit_p, &allowlist);
                                });
                                if let Err(e) = handle.await {
                                    tracing::error!("npm scan task panicked: {e}");
                                }
                            }
                            break;
                        }
                    }
                    () = tokio::time::sleep(timeout) => {
                        // Check if debounce timeout elapsed
                    }
                }

                // After receiving events or timeout, check if we should scan
                if debouncer.should_scan() {
                    let dirs: Vec<std::path::PathBuf> = debouncer.drain().into_iter().collect();
                    let audit_p = audit_path_npm.clone();
                    let allowlist = npm_shared_config
                        .read()
                        .await
                        .sentinel
                        .npm
                        .allowlist
                        .clone();
                    let handle = tokio::task::spawn_blocking(move || {
                        event_handler::handle_npm_scan_results(&dirs, &audit_p, &allowlist);
                    });
                    tokio::spawn(async move {
                        if let Err(e) = handle.await {
                            tracing::error!("npm scan task panicked: {e}");
                        }
                    });
                }
            }
        });
    }

    // Register signal handlers into platform-neutral channels.
    let (sigterm_tx, mut sigterm) = tokio::sync::mpsc::channel(1);
    let (sigint_tx, mut sigint) = tokio::sync::mpsc::channel(1);
    let (sighup_tx, mut sighup) = tokio::sync::mpsc::channel(1);
    register_signal_forwarders(&sigterm_tx, &sigint_tx, &sighup_tx);

    let ipc_semaphore = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

    // Periodic budget state persistence (every 5 minutes) to limit data loss on crash
    let mut budget_save_interval = tokio::time::interval(Duration::from_secs(300));
    // The first tick completes immediately; consume it so we don't save right at startup.
    budget_save_interval.tick().await;

    tracing::info!("daemon ready, entering main event loop");

    let mut ctx = EventLoopContext {
        start_time: &start_time,
        shared_config: &shared_config,
        shared_budget: &shared_budget,
        ipc_server: &ipc_server,
        shutdown_tx: &shutdown_tx,
        shutdown_rx: &mut shutdown_rx,
        watcher: watcher.as_ref(),
        watch_rx: &mut watch_rx,
        shared_quarantine: &shared_quarantine,
        cred_rx: &mut cred_rx,
        net_rx: &mut net_rx,
        sigterm: &mut sigterm,
        sigint: &mut sigint,
        sighup: &mut sighup,
        audit_path: &audit_path,
        ipc_semaphore: &ipc_semaphore,
        budget_save_interval: &mut budget_save_interval,
        data_dir: &paths.data_dir,
        budget_state_path: &budget_state_path,
        auth_token: &shared_auth_token,
        dummy_lock: &dummy_lock,
    };

    run_event_loop(&mut ctx).await;

    // Clean up auth token on shutdown
    auth::remove_token(&paths.data_dir);
    tracing::info!("IPC auth token removed");

    // Save budget tracker state to disk on shutdown
    save_budget_state(&shared_budget, &paths.data_dir, &budget_state_path).await;

    ExitCode::SUCCESS
}

fn register_signal_forwarders(
    sigterm_tx: &tokio::sync::mpsc::Sender<()>,
    sigint_tx: &tokio::sync::mpsc::Sender<()>,
    sighup_tx: &tokio::sync::mpsc::Sender<()>,
) {
    #[cfg(unix)]
    {
        let sigterm_tx = sigterm_tx.clone();
        tokio::spawn(async move {
            if let Ok(mut signal) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = signal.recv().await;
                let _ = sigterm_tx.send(()).await;
            }
        });
        let sigint_tx = sigint_tx.clone();
        tokio::spawn(async move {
            if let Ok(mut signal) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            {
                let _ = signal.recv().await;
                let _ = sigint_tx.send(()).await;
            }
        });
        let sighup_tx = sighup_tx.clone();
        tokio::spawn(async move {
            if let Ok(mut signal) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                while signal.recv().await.is_some() {
                    if sighup_tx.send(()).await.is_err() {
                        break;
                    }
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        let _ = (sigterm_tx, sighup_tx);
        let sigint_tx = sigint_tx.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = sigint_tx.send(()).await;
            }
        });
    }
}

/// Discover site-packages directories and start the .pth file watcher.
async fn start_pth_watcher(
    shared_config: &Arc<RwLock<SanctumConfig>>,
) -> (Option<PthWatcher>, tokio::sync::mpsc::Receiver<WatchEvent>) {
    let watch_paths = if shared_config.read().await.sentinel.watch_pth {
        let discovered = sanctum_sentinel::watcher::discover_site_packages().await;
        if discovered.is_empty() {
            tracing::warn!("no Python site-packages directories found");
        } else {
            tracing::info!(
                count = discovered.len(),
                "discovered site-packages directories"
            );
        }
        discovered
    } else {
        Vec::new()
    };

    let (watch_tx, watch_rx) = tokio::sync::mpsc::channel::<WatchEvent>(256);

    let watcher = if watch_paths.is_empty() {
        None
    } else {
        match PthWatcher::start(&watch_paths, watch_tx) {
            Ok(w) => {
                tracing::info!("filesystem watcher started");
                Some(w)
            }
            Err(e) => {
                tracing::error!(%e, "failed to start filesystem watcher");
                None
            }
        }
    };

    (watcher, watch_rx)
}

/// Start the credential file watcher if configured.
async fn start_credential_watcher(
    shared_config: &Arc<RwLock<SanctumConfig>>,
) -> (
    Option<CredentialWatcher>,
    tokio::sync::mpsc::Receiver<CredentialEvent>,
) {
    let (cred_tx, cred_rx) = tokio::sync::mpsc::channel::<CredentialEvent>(256);

    let cred_watcher = if shared_config.read().await.sentinel.watch_credentials {
        let cred_paths = sanctum_types::paths::credential_paths();
        let custom_cred_allowlist = shared_config
            .read()
            .await
            .sentinel
            .credential_allowlist
            .clone();
        if cred_paths.is_empty() {
            tracing::warn!("no credential paths found to watch");
            None
        } else {
            tracing::info!(count = cred_paths.len(), "watching credential paths");
            match CredentialWatcher::start(&cred_paths, cred_tx, custom_cred_allowlist) {
                Ok(w) => {
                    tracing::info!("credential watcher started");
                    Some(w)
                }
                Err(e) => {
                    tracing::error!(%e, "failed to start credential watcher");
                    None
                }
            }
        }
    } else {
        None
    };

    (cred_watcher, cred_rx)
}

/// Main event loop: handle IPC, filesystem, credential, npm, and signal events.
#[allow(clippy::too_many_lines)]
async fn run_event_loop(ctx: &mut EventLoopContext<'_>) {
    loop {
        // Check for day-boundary daily budget resets on each iteration
        ctx.shared_budget.lock().await.maybe_reset_daily();

        tokio::select! {
            // Handle IPC connections
            accept_result = ctx.ipc_server.accept() => {
                match accept_result {
                    Ok(mut conn) => {
                        let Ok(permit) = ctx.ipc_semaphore.clone().try_acquire_owned() else {
                            tracing::warn!("IPC connection limit reached, rejecting");
                            continue;
                        };
                        let uptime = ctx.start_time.elapsed().as_secs();
                        let watchers_active = ctx.watcher.map_or(0, |w| u32::from(w.is_alive()));
                        let shutdown_tx = ctx.shutdown_tx.clone();
                        let ipc_config = Arc::clone(ctx.shared_config);
                        let ipc_budget = Arc::clone(ctx.shared_budget);
                        let ipc_quarantine = Arc::clone(ctx.shared_quarantine);
                        let ipc_auth_token = Arc::clone(ctx.auth_token);
                        let ipc_dummy_lock = Arc::clone(ctx.dummy_lock);
                        let ipc_budget_state_path = ctx.budget_state_path.to_path_buf();

                        tokio::spawn(async move {
                            let _permit = permit;
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                handle_ipc_command(
                                    &mut conn,
                                    uptime,
                                    watchers_active,
                                    shutdown_tx,
                                    ipc_config,
                                    ipc_budget,
                                    ipc_quarantine,
                                    ipc_auth_token,
                                    ipc_dummy_lock,
                                    ipc_budget_state_path,
                                ),
                            ).await {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    tracing::warn!(%e, "IPC handler error");
                                }
                                Err(_) => {
                                    tracing::warn!("IPC connection timed out after 5s");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(%e, "failed to accept IPC connection");
                    }
                }
            }

            // Handle filesystem events (dispatched to blocking thread to avoid stalling the loop)
            Some(event) = ctx.watch_rx.recv() => {
                let config_snapshot = ctx.shared_config.read().await.clone();
                let quarantine = Arc::clone(ctx.shared_quarantine);
                let audit_path = ctx.audit_path.to_path_buf();
                let handle = tokio::task::spawn_blocking(move || {
                    let quarantine_guard = quarantine.blocking_lock();
                    event_handler::handle_watch_event(&event, &quarantine_guard, &config_snapshot, &audit_path);
                });
                tokio::spawn(async move {
                    if let Err(e) = handle.await {
                        tracing::error!("watch event task panicked: {e}");
                    }
                });
            }

            // Handle credential file events (dispatched to blocking thread for audit I/O)
            Some(cred_event) = ctx.cred_rx.recv() => {
                let audit_path = ctx.audit_path.to_path_buf();
                let handle = tokio::task::spawn_blocking(move || {
                    event_handler::handle_credential_event(&cred_event, &audit_path);
                });
                tokio::spawn(async move {
                    if let Err(e) = handle.await {
                        tracing::error!("credential event task panicked: {e}");
                    }
                });
            }

            // Handle network anomaly events (dispatched to blocking thread for audit I/O)
            Some(net_event) = ctx.net_rx.recv() => {
                let audit_path = ctx.audit_path.to_path_buf();
                let handle = tokio::task::spawn_blocking(move || {
                    event_handler::handle_network_event(&net_event, &audit_path);
                });
                tokio::spawn(async move {
                    if let Err(e) = handle.await {
                        tracing::error!("network event task panicked: {e}");
                    }
                });
            }

            // Handle SIGTERM (graceful shutdown)
            _ = ctx.sigterm.recv() => {
                tracing::info!("received SIGTERM, shutting down");
                break;
            }

            // Handle SIGINT (graceful shutdown)
            _ = ctx.sigint.recv() => {
                tracing::info!("received SIGINT, shutting down");
                break;
            }

            // Handle SIGHUP (reload config)
            _ = ctx.sighup.recv() => {
                tracing::info!("received SIGHUP, reloading configuration");
                let _ = reload_shared_config(ctx.shared_config, ctx.shared_budget).await;
            }

            // Handle IPC-initiated shutdown (C1)
            _ = ctx.shutdown_rx.recv() => {
                tracing::info!("received shutdown command via IPC, shutting down");
                break;
            }

            // Periodic budget state persistence (every 5 minutes)
            _ = ctx.budget_save_interval.tick() => {
                let budget = Arc::clone(ctx.shared_budget);
                let data_dir = ctx.data_dir.to_path_buf();
                let state_path = ctx.budget_state_path.to_path_buf();
                let handle = tokio::task::spawn_blocking(move || {
                    save_budget_state_blocking(&budget, &data_dir, &state_path);
                });
                tokio::spawn(async move {
                    if let Err(e) = handle.await {
                        tracing::error!("budget save task panicked: {e}");
                    }
                });
            }
        }
    }
}

/// Save budget tracker state to disk on shutdown (async context, called once at exit).
async fn save_budget_state(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    data_dir: &Path,
    budget_state_path: &Path,
) {
    if let Err(e) = std::fs::create_dir_all(data_dir) {
        tracing::error!(%e, "failed to create data directory for budget state");
    } else {
        let save_result = shared_budget.lock().await.save_to_file(budget_state_path);
        if let Err(e) = save_result {
            tracing::error!(%e, "failed to save budget state on shutdown");
        } else {
            tracing::info!("budget state saved");
        }
    }
}

/// Save budget tracker state to disk from a blocking (non-async) context.
///
/// Uses `blocking_lock()` instead of `.lock().await` so it can run inside
/// `spawn_blocking` without an async runtime on the current thread.
fn save_budget_state_blocking(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    data_dir: &Path,
    budget_state_path: &Path,
) {
    if let Err(e) = std::fs::create_dir_all(data_dir) {
        tracing::error!(%e, "failed to create data directory for budget state");
    } else {
        let save_result = shared_budget
            .blocking_lock()
            .save_to_file(budget_state_path);
        if let Err(e) = save_result {
            tracing::error!(%e, "failed to save budget state");
        } else {
            tracing::info!("budget state saved");
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // handler needs all shared state references
async fn handle_ipc_command(
    conn: &mut ipc::IpcConnection,
    uptime: u64,
    watchers_active: u32,
    shutdown_tx: tokio::sync::mpsc::Sender<()>,
    shared_config: Arc<RwLock<SanctumConfig>>,
    shared_budget: Arc<Mutex<BudgetTracker>>,
    shared_quarantine: Arc<Mutex<Quarantine>>,
    expected_token: Arc<String>,
    dummy_lock: Arc<Mutex<()>>,
    budget_state_path: std::path::PathBuf,
) -> Result<(), sanctum_types::errors::DaemonError> {
    let message = conn.read_message().await?;
    let command = message.command;

    // Validate auth token for commands that require it
    if command.requires_auth() {
        let authenticated = message
            .auth_token
            .as_ref()
            .is_some_and(|provided| auth::validate_token(&expected_token, provided));
        if !authenticated {
            let response = IpcResponse::Error {
                message: "authentication required".to_string(),
            };
            conn.send_response(&response).await?;
            return Ok(());
        }
    }

    let paths = WellKnownPaths::default();

    let mut should_shutdown = false;
    let mut should_persist_budget = false;

    let response = match command {
        IpcCommand::Status => {
            #[allow(clippy::cast_possible_truncation)]
            // quarantine entries are bounded well below u32::MAX
            let quarantine_count = shared_quarantine
                .lock()
                .await
                .list()
                .map_or(0, |l| l.len() as u32);
            IpcResponse::Status {
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_secs: uptime,
                watchers_active,
                quarantine_count,
            }
        }
        IpcCommand::ListQuarantine => {
            let quarantine = shared_quarantine.lock().await;
            handle_quarantine_list(&quarantine)
        }
        IpcCommand::RestoreQuarantine { id } => {
            if id.len() > 128 {
                IpcResponse::Error {
                    message: "id too long (max 128 chars)".to_string(),
                }
            } else {
                let quarantine = shared_quarantine.lock().await;
                handle_quarantine_restore(&quarantine, &id)
            }
        }
        IpcCommand::DeleteQuarantine { id } => {
            if id.len() > 128 {
                IpcResponse::Error {
                    message: "id too long (max 128 chars)".to_string(),
                }
            } else {
                let quarantine = shared_quarantine.lock().await;
                handle_quarantine_delete(&quarantine, &id)
            }
        }
        IpcCommand::ReloadConfig => {
            // Reload synchronously before responding so callers get genuine success/failure.
            match reload_shared_config(&shared_config, &shared_budget).await {
                Ok(()) => IpcResponse::Ok {
                    message: "configuration reloaded".to_string(),
                },
                Err(msg) => IpcResponse::Error {
                    message: format!("failed to reload configuration: {msg}"),
                },
            }
        }
        IpcCommand::Shutdown => {
            should_shutdown = true;
            IpcResponse::Ok {
                message: "shutdown initiated".to_string(),
            }
        }
        IpcCommand::BudgetStatus => handle_budget_status(&shared_budget).await,
        IpcCommand::BudgetSet {
            provider,
            session_cents,
            daily_cents,
        } => {
            let resp = handle_budget_set(
                &shared_budget,
                provider.as_deref(),
                session_cents,
                daily_cents,
            )
            .await;
            if matches!(resp, IpcResponse::Ok { .. }) {
                should_persist_budget = true;
            }
            resp
        }
        IpcCommand::BudgetExtend {
            provider,
            additional_cents,
        } => {
            let resp =
                handle_budget_extend(&shared_budget, provider.as_deref(), additional_cents).await;
            if matches!(resp, IpcResponse::Ok { .. }) {
                should_persist_budget = true;
            }
            resp
        }
        IpcCommand::BudgetReset { provider, daily } => {
            let resp = handle_budget_reset(&shared_budget, provider.as_deref(), daily).await;
            if matches!(resp, IpcResponse::Ok { .. }) {
                should_persist_budget = true;
            }
            resp
        }
        IpcCommand::CheckBudget {
            provider,
            model,
            estimated_cents,
            total_estimated_cents,
        } => {
            if provider.len() > 64 || model.as_ref().is_some_and(|m| m.len() > 256) {
                IpcResponse::Error {
                    message: "provider (max 64) or model (max 256) name too long".to_string(),
                }
            } else {
                let budget_cfg = shared_config.read().await.budgets.clone();
                handle_check_budget(
                    &shared_budget,
                    &budget_cfg,
                    &provider,
                    model.as_deref(),
                    estimated_cents,
                    total_estimated_cents
                        .unwrap_or(estimated_cents)
                        .max(estimated_cents),
                )
                .await
            }
        }
        IpcCommand::RecordUsage {
            usage_id,
            provider,
            model,
            input_tokens,
            output_tokens,
            cache_creation_tokens,
            cache_creation_1h_tokens,
            cache_read_tokens,
            thinking_tokens,
        } => {
            // Validate field lengths to prevent unbounded string storage/logging
            if usage_id
                .as_ref()
                .is_some_and(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
                || provider.len() > 64
                || model.len() > 256
            {
                IpcResponse::Error {
                    message: "provider (max 64) or model (max 256) name too long".to_string(),
                }
            } else if input_tokens > 100_000_000
                || output_tokens > 100_000_000
                || cache_creation_tokens > 100_000_000
                || cache_creation_1h_tokens > 100_000_000
                || cache_read_tokens > 100_000_000
                || thinking_tokens > 100_000_000
            {
                IpcResponse::Error {
                    message: "token count exceeds maximum (100,000,000)".to_string(),
                }
            } else {
                let audit_path = paths.data_dir.join("audit.log");
                let resp = handle_record_usage(
                    &shared_budget,
                    usage_id.as_deref(),
                    &provider,
                    &model,
                    input_tokens,
                    output_tokens,
                    cache_creation_tokens,
                    cache_creation_1h_tokens,
                    cache_read_tokens,
                    thinking_tokens,
                    &audit_path,
                )
                .await;
                if matches!(resp, IpcResponse::Ok { .. }) {
                    should_persist_budget = true;
                }
                resp
            }
        }
        IpcCommand::ListThreats { category, level } => {
            if category.as_ref().is_some_and(|c| c.len() > 64) {
                IpcResponse::Error {
                    message: "category too long (max 64 chars)".to_string(),
                }
            } else if level.as_ref().is_some_and(|l| l.len() > 64) {
                IpcResponse::Error {
                    message: "level too long (max 64 chars)".to_string(),
                }
            } else {
                let paths_clone = paths.clone();
                let cat = category.clone();
                let lvl = level.clone();
                match tokio::task::spawn_blocking(move || {
                    handle_list_threats(&paths_clone, cat.as_deref(), lvl.as_deref())
                })
                .await
                {
                    Ok(resp) => resp,
                    Err(e) => IpcResponse::Error {
                        message: format!("task failed: {e}"),
                    },
                }
            }
        }
        IpcCommand::GetThreatDetails { id } => {
            if id.len() > 128 {
                IpcResponse::Error {
                    message: "id too long (max 128 chars)".to_string(),
                }
            } else {
                let paths_clone = paths.clone();
                let quarantine_arc = Arc::clone(&shared_quarantine);
                match tokio::task::spawn_blocking(move || {
                    let quarantine = quarantine_arc.blocking_lock();
                    handle_get_threat_details(&paths_clone, &quarantine, &id)
                })
                .await
                {
                    Ok(resp) => resp,
                    Err(e) => IpcResponse::Error {
                        message: format!("task failed: {e}"),
                    },
                }
            }
        }
        IpcCommand::ResolveThreat { id, action, note } => {
            if id.len() > 128 {
                IpcResponse::Error {
                    message: "id too long (max 128 chars)".to_string(),
                }
            } else if action.len() > 64 {
                IpcResponse::Error {
                    message: "action too long (max 64 chars)".to_string(),
                }
            } else if note.len() > 2048 {
                IpcResponse::Error {
                    message: "note too long (max 2048 chars)".to_string(),
                }
            } else {
                let paths_clone = paths.clone();
                let quarantine_arc = Arc::clone(&shared_quarantine);
                match tokio::task::spawn_blocking(move || {
                    let quarantine = quarantine_arc.blocking_lock();
                    handle_resolve_threat(&paths_clone, &quarantine, &id, &action, &note)
                })
                .await
                {
                    Ok(resp) => resp,
                    Err(e) => IpcResponse::Error {
                        message: format!("task failed: {e}"),
                    },
                }
            }
        }
        IpcCommand::DummyMint {
            provider,
            label,
            hash,
            allowed_paths,
            require_marker,
        } => {
            let paths_clone = paths.clone();
            let lock = Arc::clone(&dummy_lock);
            match tokio::task::spawn_blocking(move || {
                let _guard = lock.blocking_lock();
                handle_dummy_mint(
                    &paths_clone,
                    &provider,
                    &label,
                    &hash,
                    allowed_paths,
                    require_marker,
                )
            })
            .await
            {
                Ok(resp) => resp,
                Err(e) => IpcResponse::Error {
                    message: format!("task failed: {e}"),
                },
            }
        }
        IpcCommand::DummyList => {
            let paths_clone = paths.clone();
            let lock = Arc::clone(&dummy_lock);
            match tokio::task::spawn_blocking(move || {
                let _guard = lock.blocking_lock();
                handle_dummy_list(&paths_clone)
            })
            .await
            {
                Ok(resp) => resp,
                Err(e) => IpcResponse::Error {
                    message: format!("task failed: {e}"),
                },
            }
        }
        IpcCommand::DummyRevoke { label, hash_prefix } => {
            let paths_clone = paths.clone();
            let lock = Arc::clone(&dummy_lock);
            match tokio::task::spawn_blocking(move || {
                let _guard = lock.blocking_lock();
                handle_dummy_revoke(&paths_clone, label.as_deref(), hash_prefix.as_deref())
            })
            .await
            {
                Ok(resp) => resp,
                Err(e) => IpcResponse::Error {
                    message: format!("task failed: {e}"),
                },
            }
        }
    };

    let response = if should_persist_budget {
        let budget = Arc::clone(&shared_budget);
        match tokio::task::spawn_blocking(move || {
            budget.blocking_lock().save_to_file(&budget_state_path)
        })
        .await
        {
            Ok(Ok(())) => response,
            Ok(Err(e)) => IpcResponse::Error {
                message: format!("budget ledger save failed: {e}"),
            },
            Err(e) => IpcResponse::Error {
                message: format!("budget ledger save task failed: {e}"),
            },
        }
    } else {
        response
    };
    conn.send_response(&response).await?;

    if should_shutdown {
        // Signal the main loop to break; ignore send error (receiver dropped = already shutting down)
        let _ = shutdown_tx.send(()).await;
    }

    Ok(())
}

fn handle_dummy_mint(
    paths: &WellKnownPaths,
    provider: &str,
    label: &str,
    hash: &str,
    allowed_paths: Vec<String>,
    require_marker: bool,
) -> IpcResponse {
    let path = sanctum_firewall::dummy_registry::registry_path(&paths.data_dir);
    let mut registry = match sanctum_firewall::dummy_registry::load_registry(&path) {
        Ok(registry) => registry,
        Err(e) => {
            return IpcResponse::Error {
                message: format!("failed to load dummy registry: {e}"),
            };
        }
    };
    match registry.insert_hash(hash, provider, label, allowed_paths, require_marker) {
        Ok(entry) => match sanctum_firewall::dummy_registry::save_registry(&path, &registry) {
            Ok(()) => IpcResponse::Ok {
                message: format!(
                    "dummy secret '{}' registered (hash {})",
                    entry.label,
                    entry.hash_prefix()
                ),
            },
            Err(e) => IpcResponse::Error {
                message: format!("failed to save dummy registry: {e}"),
            },
        },
        Err(e) => IpcResponse::Error {
            message: format!("failed to register dummy secret: {e}"),
        },
    }
}

fn handle_dummy_list(paths: &WellKnownPaths) -> IpcResponse {
    let path = sanctum_firewall::dummy_registry::registry_path(&paths.data_dir);
    match sanctum_firewall::dummy_registry::load_registry(&path) {
        Ok(registry) => IpcResponse::DummyList {
            items: registry
                .entries
                .iter()
                .map(|entry| DummyListItem {
                    label: entry.label.clone(),
                    provider: entry.provider.clone(),
                    hash_prefix: entry.hash_prefix().to_owned(),
                    allowed_paths: entry.allowed_paths.clone(),
                    require_marker: entry.require_marker,
                })
                .collect(),
        },
        Err(e) => IpcResponse::Error {
            message: format!("failed to load dummy registry: {e}"),
        },
    }
}

fn handle_dummy_revoke(
    paths: &WellKnownPaths,
    label: Option<&str>,
    hash_prefix: Option<&str>,
) -> IpcResponse {
    if label.is_none() && hash_prefix.is_none() {
        return IpcResponse::Error {
            message: "dummy revoke requires label or hash prefix".to_owned(),
        };
    }
    let path = sanctum_firewall::dummy_registry::registry_path(&paths.data_dir);
    let mut registry = match sanctum_firewall::dummy_registry::load_registry(&path) {
        Ok(registry) => registry,
        Err(e) => {
            return IpcResponse::Error {
                message: format!("failed to load dummy registry: {e}"),
            };
        }
    };
    let removed = registry.revoke(label, hash_prefix);
    match sanctum_firewall::dummy_registry::save_registry(&path, &registry) {
        Ok(()) => IpcResponse::Ok {
            message: format!("removed {removed} dummy secret entries"),
        },
        Err(e) => IpcResponse::Error {
            message: format!("failed to save dummy registry: {e}"),
        },
    }
}

/// List quarantine entries and return the IPC response.
fn handle_quarantine_list(quarantine: &Quarantine) -> IpcResponse {
    match quarantine.list() {
        Ok(entries) => {
            let items = entries
                .iter()
                .map(|e| QuarantineListItem {
                    id: e.id.clone(),
                    original_path: e.metadata.original_path.display().to_string(),
                    reason: e.metadata.reason.clone(),
                    quarantined_at: sanctum_types::threat::timestamp_utc(e.quarantined_at),
                })
                .collect();
            IpcResponse::QuarantineList { items }
        }
        Err(e) => IpcResponse::Error {
            message: format!("failed to list quarantine: {e}"),
        },
    }
}

/// Restore a quarantine entry and return the IPC response.
fn handle_quarantine_restore(quarantine: &Quarantine, id: &str) -> IpcResponse {
    match quarantine.restore(id) {
        Ok(()) => IpcResponse::Ok {
            message: format!("restored quarantine entry {id}"),
        },
        Err(e) => IpcResponse::Error {
            message: format!("failed to restore {id}: {e}"),
        },
    }
}

/// Delete a quarantine entry and return the IPC response.
fn handle_quarantine_delete(quarantine: &Quarantine, id: &str) -> IpcResponse {
    match quarantine.delete(id) {
        Ok(()) => IpcResponse::Ok {
            message: format!("deleted quarantine entry {id}"),
        },
        Err(e) => IpcResponse::Error {
            message: format!("failed to delete {id}: {e}"),
        },
    }
}

/// Retrieve budget status from the tracker and return the IPC response.
async fn handle_budget_status(shared_budget: &Arc<Mutex<BudgetTracker>>) -> IpcResponse {
    let statuses = shared_budget.lock().await.all_statuses();
    let providers = statuses
        .into_iter()
        .map(|s| ProviderBudgetInfo {
            name: s.provider.to_string(),
            session_spent_cents: s.session_spent_cents,
            session_limit_cents: s.session_limit_cents,
            daily_spent_cents: s.daily_spent_cents,
            daily_limit_cents: s.daily_limit_cents,
            alert_triggered: s.alert_triggered,
            session_exceeded: s.session_exceeded,
            daily_exceeded: s.daily_exceeded,
        })
        .collect();
    IpcResponse::BudgetStatus { providers }
}

/// Update budget limits (default or per-provider) and return the IPC response.
async fn handle_budget_set(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    provider: Option<&str>,
    session_cents: Option<u64>,
    daily_cents: Option<u64>,
) -> IpcResponse {
    if let Some(name) = provider {
        let Some(prov) = Provider::parse_name(name) else {
            return IpcResponse::Error {
                message: format!("unknown provider: {name}"),
            };
        };
        let mut tracker = shared_budget.lock().await;
        tracker.set_provider_limits(prov, session_cents, daily_cents);
        drop(tracker);
        IpcResponse::Ok {
            message: format!("budget limits updated for {prov}"),
        }
    } else {
        let mut tracker = shared_budget.lock().await;
        if let Some(cents) = session_cents {
            tracker.set_default_session_limit(Some(cents));
        }
        if let Some(cents) = daily_cents {
            tracker.set_default_daily_limit(Some(cents));
        }
        drop(tracker);
        IpcResponse::Ok {
            message: "default budget limits updated".to_string(),
        }
    }
}

/// Extend session budget for a specific provider or all active providers.
async fn handle_budget_extend(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    provider: Option<&str>,
    additional_cents: u64,
) -> IpcResponse {
    if let Some(name) = provider {
        let Some(prov) = Provider::parse_name(name) else {
            return IpcResponse::Error {
                message: format!("unknown provider: {name}"),
            };
        };
        shared_budget
            .lock()
            .await
            .extend_provider_session(prov, additional_cents);
        IpcResponse::Ok {
            message: format!("session budget extended by {additional_cents} cents for {prov}"),
        }
    } else {
        let mut tracker = shared_budget.lock().await;
        let providers: Vec<Provider> = tracker
            .all_statuses()
            .into_iter()
            .map(|s| s.provider)
            .collect();
        for p in providers {
            tracker.extend_provider_session(p, additional_cents);
        }
        drop(tracker);
        IpcResponse::Ok {
            message: format!(
                "session budget extended by {additional_cents} cents for all providers"
            ),
        }
    }
}

/// Reset session or daily budget counters (for one provider or all providers).
async fn handle_budget_reset(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    provider: Option<&str>,
    daily: bool,
) -> IpcResponse {
    if let Some(name) = provider {
        let Some(prov) = Provider::parse_name(name) else {
            return IpcResponse::Error {
                message: format!("unknown provider: {name}"),
            };
        };
        let mut tracker = shared_budget.lock().await;
        if daily {
            tracker.reset_provider_daily(prov);
            drop(tracker);
            IpcResponse::Ok {
                message: format!("daily budget counters reset for {prov}"),
            }
        } else {
            tracker.reset_provider_session(prov);
            drop(tracker);
            IpcResponse::Ok {
                message: format!("session budget counters reset for {prov}"),
            }
        }
    } else {
        let mut tracker = shared_budget.lock().await;
        if daily {
            tracker.reset_daily();
            drop(tracker);
            IpcResponse::Ok {
                message: "daily budget counters reset for all providers".to_string(),
            }
        } else {
            tracker.reset_session();
            drop(tracker);
            IpcResponse::Ok {
                message: "session budget counters reset".to_string(),
            }
        }
    }
}

/// Evaluate whether a request for `provider` (and optional `model`) is within budget
/// and allowed by the configured model allowlist (used by proxy IPC sync).
async fn handle_check_budget(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    budget_config: &sanctum_types::config::BudgetConfig,
    provider_str: &str,
    model: Option<&str>,
    estimated_cents: u64,
    total_estimated_cents: u64,
) -> IpcResponse {
    let Some(provider) = Provider::parse_name(provider_str) else {
        return IpcResponse::Error {
            message: format!("unknown provider: {provider_str}"),
        };
    };

    let mut tracker = shared_budget.lock().await;
    tracker.maybe_reset_daily();
    let status = tracker.status(provider);

    let binding_limit = Some(
        budget_config.action_on_limit == sanctum_types::config::PolicyAction::Block
            && tracker.has_limit(provider),
    );

    // Check model allowlist first if a model was supplied
    if let Some(model_name) = model {
        let unidentified_restricted = model_name.is_empty()
            && budget_config
                .providers
                .get(provider.config_key())
                .is_some_and(|cfg| cfg.allowed_models.is_some());
        if unidentified_restricted
            || !sanctum_budget::is_model_allowed(&provider, model_name, budget_config)
        {
            return IpcResponse::BudgetCheck {
                binding_limit,
                allowed: false,
                warning: None,
                reason: Some(format!(
                    "model '{model_name}' is not allowed for provider {provider}"
                )),
                session_spent_cents: status.session_spent_cents,
                daily_spent_cents: status.daily_spent_cents,
            };
        }
    }

    let enforcement = sanctum_budget::check_budget_with_pending(
        &tracker,
        provider,
        estimated_cents,
        total_estimated_cents,
    );
    drop(tracker);

    match enforcement {
        EnforcementResult::Allowed => IpcResponse::BudgetCheck {
            binding_limit,
            allowed: true,
            warning: None,
            reason: None,
            session_spent_cents: status.session_spent_cents,
            daily_spent_cents: status.daily_spent_cents,
        },
        EnforcementResult::Warning { message, .. } => IpcResponse::BudgetCheck {
            binding_limit,
            allowed: true,
            warning: Some(message),
            reason: None,
            session_spent_cents: status.session_spent_cents,
            daily_spent_cents: status.daily_spent_cents,
        },
        EnforcementResult::Blocked { message } => match budget_config.action_on_limit {
            sanctum_types::config::PolicyAction::Warn => IpcResponse::BudgetCheck {
                binding_limit,
                allowed: true,
                warning: Some(message),
                reason: None,
                session_spent_cents: status.session_spent_cents,
                daily_spent_cents: status.daily_spent_cents,
            },
            sanctum_types::config::PolicyAction::Log => {
                tracing::info!(%message, "daemon budget limit exceeded");
                IpcResponse::BudgetCheck {
                    binding_limit,
                    allowed: true,
                    warning: None,
                    reason: None,
                    session_spent_cents: status.session_spent_cents,
                    daily_spent_cents: status.daily_spent_cents,
                }
            }
            _ => IpcResponse::BudgetCheck {
                binding_limit,
                allowed: false,
                warning: None,
                reason: Some(message),
                session_spent_cents: status.session_spent_cents,
                daily_spent_cents: status.daily_spent_cents,
            },
        },
    }
}

/// Parse a provider string and record token usage, returning the budget status.
///
/// When recording pushes spend over a session, daily, or aggregate `total_daily` limit,
/// emits a `BudgetOverrun` `ThreatEvent` to the audit log with `Action::Alerted`
/// (recording is post-hoc; pre-flight blocking happens via `CheckBudget` in the proxy).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_record_usage(
    shared_budget: &Arc<Mutex<BudgetTracker>>,
    usage_id: Option<&str>,
    provider_str: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cache_creation_tokens: u64,
    cache_creation_1h_tokens: u64,
    cache_read_tokens: u64,
    thinking_tokens: u64,
    audit_path: &Path,
) -> IpcResponse {
    let Some(provider) = Provider::parse_name(provider_str) else {
        return IpcResponse::Error {
            message: format!("unknown provider: {provider_str}"),
        };
    };

    let usage = TokenUsage {
        provider,
        model: model.to_string(),
        input_tokens,
        output_tokens,
        cache_creation_tokens,
        cache_creation_1h_tokens,
        cache_read_tokens,
        thinking_tokens,
    };

    let (
        status,
        total_daily_exceeded,
        total_daily_spent,
        total_daily_limit,
        total_monthly_exceeded,
        total_monthly_spent,
        total_monthly_limit,
    ) = {
        let mut tracker = shared_budget.lock().await;
        tracker.maybe_reset_daily();
        let status = tracker.record_token_usage_once(&usage, usage_id);
        let total_exceeded = tracker.is_total_daily_exceeded(0);
        let total_spent = tracker.total_daily_spent_cents();
        let total_limit = tracker.total_daily_limit_cents().unwrap_or(0);
        let monthly_exceeded = tracker.is_total_monthly_exceeded(0);
        let monthly_spent = tracker.total_monthly_spent_cents();
        let monthly_limit = tracker.total_monthly_limit_cents().unwrap_or(0);
        drop(tracker);
        (
            status,
            total_exceeded,
            total_spent,
            total_limit,
            monthly_exceeded,
            monthly_spent,
            monthly_limit,
        )
    };

    // Emit BudgetOverrun threat events for each exceeded limit.
    for (exceeded, exceeded_type, limit, spent) in [
        (
            status.session_exceeded,
            "session",
            status.session_limit_cents.unwrap_or(0),
            status.session_spent_cents,
        ),
        (
            status.daily_exceeded,
            "daily",
            status.daily_limit_cents.unwrap_or(0),
            status.daily_spent_cents,
        ),
        (
            total_daily_exceeded,
            "total_daily",
            total_daily_limit,
            total_daily_spent,
        ),
        (
            total_monthly_exceeded,
            "total_monthly",
            total_monthly_limit,
            total_monthly_spent,
        ),
    ] {
        if exceeded {
            let event = sanctum_types::threat::ThreatEvent {
                timestamp: time::OffsetDateTime::now_utc(),
                level: sanctum_types::threat::ThreatLevel::Critical,
                category: sanctum_types::threat::ThreatCategory::BudgetOverrun,
                description: format!(
                    "{provider} {exceeded_type} budget exceeded: {spent}c spent, {limit}c limit (model: {model})"
                ),
                source_path: std::path::PathBuf::from(format!("budget:{provider}")),
                creator_pid: None,
                creator_exe: None,
                action_taken: sanctum_types::threat::Action::Alerted,
            };

            let audit = audit_path.to_path_buf();
            let handle = tokio::task::spawn_blocking(move || {
                audit::append_audit_event(&event, &audit);
            });
            tokio::spawn(async move {
                if let Err(e) = handle.await {
                    tracing::error!("audit write task panicked: {e}");
                }
            });
        }
    }

    IpcResponse::Ok {
        message: format!(
            "{provider}: session {session}c/{session_limit}, daily {daily}c/{daily_limit}",
            session = status.session_spent_cents,
            session_limit = status
                .session_limit_cents
                .map_or_else(|| "unlimited".to_string(), |c| format!("{c}c")),
            daily = status.daily_spent_cents,
            daily_limit = status
                .daily_limit_cents
                .map_or_else(|| "unlimited".to_string(), |c| format!("{c}c")),
        ),
    }
}

// ============================================================
// Threat / fix helpers
// ============================================================

/// Maximum length of a single JSONL log line read from disk (128 KB).
/// Prevents OOM if a log file contains a corrupted multi-GB line without newlines.
const MAX_LOG_LINE_BYTES: usize = 128 * 1024;

/// Read bounded lines from a `BufRead` without allocating unbounded memory on a
/// line lacking a newline. Oversized lines are discarded cleanly.
fn for_each_bounded_line<R: std::io::BufRead>(mut reader: R, mut f: impl FnMut(&str)) {
    let mut buf = Vec::with_capacity(1024);
    loop {
        buf.clear();
        let mut oversized = false;
        let mut total = 0usize;
        loop {
            let available = match reader.fill_buf() {
                Ok([]) => break,
                Ok(chunk) => chunk,
                Err(e) => {
                    tracing::warn!(%e, "error reading log file");
                    return;
                }
            };
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let to_take = pos + 1;
                if !oversized && total + to_take <= MAX_LOG_LINE_BYTES {
                    buf.extend_from_slice(&available[..pos]);
                } else {
                    oversized = true;
                }
                reader.consume(to_take);
                break;
            }
            let len = available.len();
            if !oversized && total + len <= MAX_LOG_LINE_BYTES {
                buf.extend_from_slice(available);
            } else {
                oversized = true;
            }
            total = total.saturating_add(len);
            reader.consume(len);
        }
        if buf.is_empty() && !oversized {
            break;
        }
        if oversized {
            tracing::warn!("skipping oversized log line (>{MAX_LOG_LINE_BYTES} bytes)");
            continue;
        }
        if let Ok(line) = std::str::from_utf8(&buf) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                f(trimmed);
            }
        } else {
            tracing::warn!("skipping non-UTF-8 log line");
        }
    }
}

/// Read threat events from the audit log (including rotated `.1` file in chronological order),
/// returning at most `max_events` most recent entries.
fn read_audit_events(
    paths: &WellKnownPaths,
    max_events: usize,
) -> Vec<sanctum_types::threat::ThreatEvent> {
    use std::collections::VecDeque;

    if max_events == 0 {
        return Vec::new();
    }
    let audit_path = paths.data_dir.join("audit.log");
    let log_files = sanctum_types::audit::log_paths_chronological(&audit_path);
    if log_files.is_empty() {
        return Vec::new();
    }

    let capacity = max_events.min(1024);
    let mut ring: VecDeque<sanctum_types::threat::ThreatEvent> = VecDeque::with_capacity(capacity);
    for path in log_files {
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let reader = std::io::BufReader::new(file);
        for_each_bounded_line(reader, |trimmed| {
            match serde_json::from_str::<sanctum_types::threat::ThreatEvent>(trimmed) {
                Ok(event) => {
                    if ring.len() >= max_events {
                        ring.pop_front();
                    }
                    ring.push_back(event);
                }
                Err(e) => {
                    tracing::warn!(%e, "skipping malformed audit log line");
                }
            }
        });
    }
    ring.into()
}

/// Read resolved threat IDs from the resolution log (including rotated `.1` file),
/// bounded to `max_entries` most recent.
fn read_resolved_ids(
    paths: &WellKnownPaths,
    max_entries: usize,
) -> std::collections::HashSet<String> {
    use std::collections::VecDeque;

    if max_entries == 0 {
        return std::collections::HashSet::new();
    }
    let resolution_path = paths.data_dir.join("resolutions.log");
    let log_files = sanctum_types::audit::log_paths_chronological(&resolution_path);
    if log_files.is_empty() {
        return std::collections::HashSet::new();
    }

    let capacity = max_entries.min(1024);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(capacity);
    for path in log_files {
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let reader = std::io::BufReader::new(file);
        for_each_bounded_line(reader, |trimmed| {
            match serde_json::from_str::<sanctum_types::threat::ThreatResolution>(trimmed) {
                Ok(r) => {
                    if ring.len() >= max_entries {
                        ring.pop_front();
                    }
                    ring.push_back(r.threat_id);
                }
                Err(e) => {
                    tracing::warn!(%e, "skipping malformed resolution log line");
                }
            }
        });
    }
    ring.into_iter().collect()
}

/// Append a resolution entry to the resolution log.
///
/// Returns an error description if the write fails so the caller can
/// propagate it to the IPC client.
fn append_resolution(
    paths: &WellKnownPaths,
    resolution: &sanctum_types::threat::ThreatResolution,
) -> Result<(), String> {
    append_resolution_inner(paths, resolution)
        .map_err(|e| format!("failed to write resolution log entry: {e}"))
}

/// Maximum resolution log file size before rotation (10 MB).
const MAX_RESOLUTION_LOG_BYTES: u64 = 10 * 1024 * 1024;

fn append_resolution_inner(
    paths: &WellKnownPaths,
    resolution: &sanctum_types::threat::ThreatResolution,
) -> Result<(), std::io::Error> {
    use std::io::Write;

    let resolution_path = paths.data_dir.join("resolutions.log");

    // Ensure parent directory exists
    if let Some(parent) = resolution_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let lock_path = resolution_path.with_extension("log.lock");
    let lock_file = sanctum_types::fs_safety::safe_append_open(&lock_path)?;
    lock_file.lock()?;

    // Rotate safely under the exclusive lock if the log exceeds the size threshold
    if let Ok(metadata) = std::fs::symlink_metadata(&resolution_path) {
        if !metadata.file_type().is_symlink() && metadata.len() >= MAX_RESOLUTION_LOG_BYTES {
            let rotated = resolution_path.with_extension("log.1");
            if let Ok(rot_meta) = std::fs::symlink_metadata(&rotated) {
                if rot_meta.file_type().is_symlink() {
                    let _ = std::fs::remove_file(&rotated);
                }
            }
            let _ = std::fs::rename(&resolution_path, rotated);
            tracing::info!(
                "rotated resolution log (exceeded {} bytes)",
                MAX_RESOLUTION_LOG_BYTES
            );
        }
    }

    let mut file = sanctum_types::fs_safety::safe_append_open(&resolution_path)?;

    let json = serde_json::to_string(resolution).map_err(std::io::Error::other)?;
    writeln!(file, "{json}")?;
    file.sync_all()?;
    drop(lock_file);
    Ok(())
}

/// Maximum number of threat items returned in a single `ListThreats` response.
const MAX_THREAT_LIST_ITEMS: usize = 500;

/// Maximum serialized byte budget for `ListThreats` items so the JSON response
/// always fits comfortably inside the 64 KB IPC frame limit (`MAX_MESSAGE_SIZE`).
const MAX_THREAT_LIST_BYTES: usize = 56 * 1024;

/// List unresolved threats, optionally filtered by category and level.
fn handle_list_threats(
    paths: &WellKnownPaths,
    category: Option<&str>,
    level: Option<&str>,
) -> IpcResponse {
    let events = read_audit_events(paths, MAX_AUDIT_EVENTS);
    let resolved = read_resolved_ids(paths, MAX_AUDIT_EVENTS);

    let mut threats = Vec::new();
    let mut approx_bytes: usize = 64; // JSON envelope overhead
    let mut truncated = false;

    for event in &events {
        let id = event.threat_id();

        // Skip resolved threats
        if resolved.contains(&id) {
            continue;
        }

        // Apply category filter
        if let Some(cat) = category {
            let event_cat = format!("{:?}", event.category);
            if !event_cat.eq_ignore_ascii_case(cat) {
                continue;
            }
        }

        // Apply level filter
        if let Some(lvl) = level {
            let event_lvl = format!("{:?}", event.level);
            if !event_lvl.eq_ignore_ascii_case(lvl) {
                continue;
            }
        }

        let item = ThreatListItem {
            id,
            timestamp: sanctum_types::threat::timestamp_utc(event.timestamp),
            level: format!("{:?}", event.level),
            category: format!("{:?}", event.category),
            description: event.description.clone(),
            source_path: event.source_path.display().to_string(),
            action_taken: format!("{:?}", event.action_taken),
        };

        let item_bytes = serde_json::to_vec(&item).map_or(512, |v| v.len() + 2);
        if threats.len() >= MAX_THREAT_LIST_ITEMS
            || (!threats.is_empty()
                && approx_bytes.saturating_add(item_bytes) > MAX_THREAT_LIST_BYTES)
        {
            truncated = true;
            break;
        }
        approx_bytes = approx_bytes.saturating_add(item_bytes);
        threats.push(item);
    }

    IpcResponse::ThreatList { threats, truncated }
}

/// Get detailed information about a specific threat.
fn handle_get_threat_details(
    paths: &WellKnownPaths,
    quarantine: &sanctum_sentinel::pth::quarantine::Quarantine,
    id: &str,
) -> IpcResponse {
    let events = read_audit_events(paths, MAX_AUDIT_EVENTS);

    let Some(event) = events.iter().find(|e| e.threat_id() == id) else {
        return IpcResponse::Error {
            message: format!("threat not found: {id}"),
        };
    };

    // Check for a matching quarantine entry by comparing source_path
    let quarantine_id = quarantine.list().ok().and_then(|entries| {
        entries
            .into_iter()
            .find(|entry| entry.metadata.original_path == event.source_path)
            .map(|entry| entry.id)
    });

    IpcResponse::ThreatDetails {
        id: id.to_string(),
        timestamp: sanctum_types::threat::timestamp_utc(event.timestamp),
        level: format!("{:?}", event.level),
        category: format!("{:?}", event.category),
        description: event.description.clone(),
        source_path: event.source_path.display().to_string(),
        creator_pid: event.creator_pid,
        creator_exe: event.creator_exe.as_ref().map(|p| p.display().to_string()),
        action_taken: format!("{:?}", event.action_taken),
        quarantine_id,
    }
}

/// Resolve a threat by performing the specified action.
fn handle_resolve_threat(
    paths: &WellKnownPaths,
    quarantine: &sanctum_sentinel::pth::quarantine::Quarantine,
    id: &str,
    action: &str,
    note: &str,
) -> IpcResponse {
    use sanctum_types::threat::{ResolutionAction, ThreatResolution};

    let events = read_audit_events(paths, MAX_AUDIT_EVENTS);

    let Some(event) = events.iter().find(|e| e.threat_id() == id) else {
        return IpcResponse::Error {
            message: format!("threat not found: {id}"),
        };
    };

    // Find matching quarantine entry by source_path
    let quarantine_entry = quarantine.list().ok().and_then(|entries| {
        entries
            .into_iter()
            .find(|entry| entry.metadata.original_path == event.source_path)
    });

    let resolution_action = match action {
        "restore" => {
            if let Some(ref entry) = quarantine_entry {
                if let Err(e) = quarantine.restore(&entry.id) {
                    return IpcResponse::Error {
                        message: format!("failed to restore quarantined file: {e}"),
                    };
                }
            }
            ResolutionAction::Restored
        }
        "delete" => {
            if let Some(ref entry) = quarantine_entry {
                if let Err(e) = quarantine.delete(&entry.id) {
                    return IpcResponse::Error {
                        message: format!("failed to delete quarantined file: {e}"),
                    };
                }
            }
            ResolutionAction::Deleted
        }
        "dismiss" => ResolutionAction::Dismissed,
        "allowlist" => ResolutionAction::Allowlisted,
        other => {
            return IpcResponse::Error {
                message: format!("unknown resolution action: {other}"),
            };
        }
    };

    // Sanitise note: strip control characters (except newline) and cap length
    let sanitised_note: String = note
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(1024)
        .collect();

    let resolution = ThreatResolution {
        threat_id: id.to_string(),
        resolved_at: time::OffsetDateTime::now_utc(),
        resolution: resolution_action,
        note: sanitised_note,
    };

    if let Err(e) = append_resolution(paths, &resolution) {
        return IpcResponse::Error { message: e };
    }

    IpcResponse::Ok {
        message: format!("threat {id} resolved with action: {action}"),
    }
}

/// Reload configuration from disk into the shared config and update live budget limits.
async fn reload_shared_config(
    shared_config: &Arc<RwLock<SanctumConfig>>,
    shared_budget: &Arc<Mutex<BudgetTracker>>,
) -> Result<(), String> {
    match config::load_and_resolve() {
        Ok(new_config) => {
            shared_budget
                .lock()
                .await
                .update_limits_from_config(&new_config.budgets);
            *shared_config.write().await = new_config;
            tracing::info!("configuration and budget limits reloaded");
            tracing::info!("note: watcher configuration changes (watch_pth, watch_credentials, watch_network) require a daemon restart to take effect");
            Ok(())
        }
        Err(e) => {
            tracing::error!(%e, "failed to reload config");
            Err(e.to_string())
        }
    }
}

fn handle_stop(paths: &WellKnownPaths) -> ExitCode {
    let manager = daemon::DaemonManager::new(paths.pid_file.clone());
    match manager.check_existing() {
        Ok(Some(pid)) => match send_control_command(paths, IpcCommand::Shutdown) {
            Ok(IpcResponse::Ok { message }) => {
                tracing::info!(pid, %message, "daemon accepted graceful shutdown");
                ExitCode::SUCCESS
            }
            Ok(response) => {
                tracing::warn!(
                    pid,
                    ?response,
                    "daemon rejected graceful shutdown; falling back to process termination"
                );
                terminate_daemon_process(pid)
            }
            Err(e) => {
                tracing::warn!(pid, %e, "failed to request graceful shutdown; falling back to process termination");
                terminate_daemon_process(pid)
            }
        },
        Ok(None) => {
            tracing::info!("no daemon is running");
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(%e, "failed to check daemon status");
            ExitCode::FAILURE
        }
    }
}

/// Maximum number of audit events to load into memory from the audit log.
const MAX_AUDIT_EVENTS: usize = 10_000;

/// Maximum number of concurrent IPC connections.
const MAX_IPC_CONNECTIONS: usize = 64;

fn handle_reload(paths: &WellKnownPaths) -> ExitCode {
    let manager = daemon::DaemonManager::new(paths.pid_file.clone());
    match manager.check_existing() {
        Ok(Some(pid)) => match send_control_command(paths, IpcCommand::ReloadConfig) {
            Ok(IpcResponse::Ok { message }) => {
                tracing::info!(pid, %message, "daemon reloaded configuration via IPC");
                ExitCode::SUCCESS
            }
            Ok(response) => {
                tracing::warn!(
                    pid,
                    ?response,
                    "daemon rejected IPC reload; trying platform fallback"
                );
                reload_daemon_process(pid)
            }
            Err(e) => {
                tracing::warn!(pid, %e, "failed to request IPC reload; trying platform fallback");
                reload_daemon_process(pid)
            }
        },
        Ok(None) => {
            tracing::error!("no daemon is running");
            ExitCode::FAILURE
        }
        Err(e) => {
            tracing::error!(%e, "failed to check daemon status");
            ExitCode::FAILURE
        }
    }
}

fn send_control_command(
    paths: &WellKnownPaths,
    command: IpcCommand,
) -> Result<IpcResponse, String> {
    let auth_token = if command.requires_auth() {
        Some(auth::read_token(&paths.data_dir).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let endpoint = paths.ipc_endpoint();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        tokio::time::timeout(Duration::from_secs(5), async move {
            let mut stream = sanctum_types::ipc_transport::connect_async(&endpoint)
                .await
                .map_err(|e| e.to_string())?;
            let message = sanctum_types::ipc::IpcMessage {
                command,
                auth_token,
            };
            let payload = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
            sanctum_types::ipc::write_frame(&mut stream, &payload)
                .await
                .map_err(|e| e.to_string())?;
            let response_payload = sanctum_types::ipc::read_frame(&mut stream)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::from_slice(&response_payload).map_err(|e| e.to_string())
        })
        .await
        .map_err(|_| "IPC control command timed out after 5s".to_string())?
    })
}

fn terminate_daemon_process(pid: u32) -> ExitCode {
    if pid == 0 {
        tracing::error!("refusing to signal PID 0 (process group)");
        return ExitCode::FAILURE;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            tracing::error!(pid, "PID exceeds i32::MAX, cannot send signal");
            return ExitCode::FAILURE;
        };
        tracing::info!(pid, "sending SIGTERM to daemon");
        match nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(raw_pid),
            nix::sys::signal::Signal::SIGTERM,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(pid, %e, "failed to send SIGTERM to daemon");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(windows)]
    {
        tracing::info!(pid, "stopping daemon process with taskkill fallback");
        match std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T"])
            .status()
        {
            Ok(status) if status.success() => ExitCode::SUCCESS,
            Ok(status) => {
                tracing::error!(pid, %status, "taskkill failed");
                ExitCode::FAILURE
            }
            Err(e) => {
                tracing::error!(pid, %e, "failed to run taskkill");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        tracing::error!("process termination is unsupported on this platform");
        ExitCode::FAILURE
    }
}

fn reload_daemon_process(pid: u32) -> ExitCode {
    if pid == 0 {
        tracing::error!("refusing to send SIGHUP to PID 0 (process group)");
        return ExitCode::FAILURE;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            tracing::error!(pid, "PID exceeds i32::MAX, cannot send signal");
            return ExitCode::FAILURE;
        };
        tracing::info!(pid, "sending SIGHUP to daemon");
        match nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(raw_pid),
            nix::sys::signal::Signal::SIGHUP,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(pid, %e, "failed to send SIGHUP to daemon");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(windows)]
    {
        let _ = pid;
        tracing::error!("daemon reload on Windows requires IPC; no signal fallback is available");
        ExitCode::FAILURE
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        tracing::error!("daemon reload is unsupported on this platform");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use sanctum_types::threat::{Action, ThreatCategory, ThreatEvent, ThreatLevel};
    use std::io::Write;
    use std::path::PathBuf;

    fn write_events_to_audit_log(dir: &std::path::Path, count: usize) -> WellKnownPaths {
        let data_dir = dir.join("data");
        std::fs::create_dir_all(&data_dir).expect("create data dir");
        let audit_path = data_dir.join("audit.log");
        let mut file = std::fs::File::create(&audit_path).expect("create audit.log");
        for i in 0..count {
            let event = ThreatEvent {
                timestamp: time::OffsetDateTime::now_utc(),
                level: ThreatLevel::Critical,
                category: ThreatCategory::PthInjection,
                description: format!("event-{i}"),
                source_path: PathBuf::from(format!("/test/file-{i}.pth")),
                creator_pid: Some(1234),
                creator_exe: None,
                action_taken: Action::Quarantined,
            };
            let json = serde_json::to_string(&event).expect("serialize");
            writeln!(file, "{json}").expect("write");
        }
        WellKnownPaths {
            ssh_dir: dir.join(".ssh"),
            data_dir,
            config_dir: dir.join("config"),
            quarantine_dir: dir.join("quarantine"),
            log_dir: dir.join("logs"),
            pid_file: dir.join("sanctum.pid"),
            socket_path: dir.join("sanctum.sock"),
        }
    }

    #[test]
    fn read_audit_events_returns_all_when_under_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = write_events_to_audit_log(dir.path(), 5);
        let events = read_audit_events(&paths, 100);
        assert_eq!(events.len(), 5);
    }

    #[test]
    fn read_audit_events_truncates_to_max() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = write_events_to_audit_log(dir.path(), 20);
        let events = read_audit_events(&paths, 10);
        assert_eq!(events.len(), 10);
        // Should keep the most recent (last) events
        assert_eq!(events[0].description, "event-10");
        assert_eq!(events[9].description, "event-19");
    }

    #[test]
    fn read_audit_events_returns_empty_for_missing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = WellKnownPaths {
            ssh_dir: dir.path().join(".ssh"),
            data_dir: dir.path().join("nonexistent"),
            config_dir: dir.path().join("config"),
            quarantine_dir: dir.path().join("quarantine"),
            log_dir: dir.path().join("logs"),
            pid_file: dir.path().join("sanctum.pid"),
            socket_path: dir.path().join("sanctum.sock"),
        };
        let events = read_audit_events(&paths, 100);
        assert!(events.is_empty());
    }

    #[test]
    fn read_audit_events_with_zero_max_returns_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = write_events_to_audit_log(dir.path(), 5);
        let events = read_audit_events(&paths, 0);
        assert!(events.is_empty());
    }

    #[test]
    fn read_resolved_ids_bounded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("create data dir");
        let resolution_path = data_dir.join("resolutions.log");
        let mut file = std::fs::File::create(&resolution_path).expect("create resolutions.log");
        for i in 0..20 {
            let resolution = sanctum_types::threat::ThreatResolution {
                threat_id: format!("threat-{i}"),
                resolved_at: time::OffsetDateTime::now_utc(),
                resolution: sanctum_types::threat::ResolutionAction::Dismissed,
                note: "test".to_string(),
            };
            let json = serde_json::to_string(&resolution).expect("serialize");
            writeln!(file, "{json}").expect("write");
        }
        let paths = WellKnownPaths {
            ssh_dir: dir.path().join(".ssh"),
            data_dir,
            config_dir: dir.path().join("config"),
            quarantine_dir: dir.path().join("quarantine"),
            log_dir: dir.path().join("logs"),
            pid_file: dir.path().join("sanctum.pid"),
            socket_path: dir.path().join("sanctum.sock"),
        };
        let ids = read_resolved_ids(&paths, 10);
        assert_eq!(ids.len(), 10);
        // Should contain the most recent IDs (10-19)
        for i in 10..20 {
            assert!(ids.contains(&format!("threat-{i}")));
        }
    }

    #[test]
    #[allow(clippy::significant_drop_tightening)]
    fn ipc_semaphore_limits_permits() {
        let sem = Arc::new(Semaphore::new(2));
        let p1 = sem.clone().try_acquire_owned();
        assert!(p1.is_ok());
        let p2 = sem.clone().try_acquire_owned();
        assert!(p2.is_ok());
        let p3 = sem.clone().try_acquire_owned();
        assert!(p3.is_err(), "third permit should be rejected");
        drop(p1);
        let p4 = sem.try_acquire_owned();
        assert!(p4.is_ok(), "permit should be available after drop");
    }

    // ============================================================
    // H4: ListThreats truncation
    // ============================================================

    #[test]
    fn list_threats_truncates_at_max() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Write more events than MAX_THREAT_LIST_ITEMS (500)
        let paths = write_events_to_audit_log(dir.path(), 600);
        let response = handle_list_threats(&paths, None, None);
        match response {
            IpcResponse::ThreatList { threats, truncated } => {
                assert!(
                    !threats.is_empty() && threats.len() <= MAX_THREAT_LIST_ITEMS,
                    "returned threats should be bounded by item & frame limits, got {}",
                    threats.len()
                );
                assert!(
                    truncated,
                    "truncated should be true when items exceed the item or byte limit"
                );
                // Serialized response MUST fit within IPC frame limit (64 KB).
                let encoded = serde_json::to_vec(&IpcResponse::ThreatList { threats, truncated })
                    .expect("serialize ThreatList");
                assert!(
                    encoded.len() < 64 * 1024,
                    "ThreatList frame {} bytes must stay under 64 KB",
                    encoded.len()
                );
            }
            other => panic!("expected ThreatList, got {other:?}"),
        }
    }

    // ============================================================
    // BudgetOverrun ThreatEvent emission
    // ============================================================

    #[tokio::test]
    async fn record_usage_emits_budget_overrun_when_session_exceeded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        std::fs::create_dir_all(&log_dir).expect("create log dir");
        let audit_path = log_dir.join("audit.log");

        // Create a tracker with a very low session limit (100 cents = $1)
        let config = sanctum_types::config::BudgetConfig {
            default_session: Some(sanctum_types::config::BudgetAmount { cents: 100 }),
            default_daily: None,
            alert_at_percent: 75,
            ..Default::default()
        };
        let tracker = BudgetTracker::new(&config);
        let shared = Arc::new(Mutex::new(tracker));

        // Record massive usage that exceeds the session limit
        let response = handle_record_usage(
            &shared,
            None,
            "openai",
            "gpt-4o",
            10_000_000, // enough to exceed $1
            0,
            0,
            0,
            0,
            0,
            &audit_path,
        )
        .await;

        // Should succeed (not an error response)
        match &response {
            IpcResponse::Ok { message } => {
                assert!(
                    message.contains("OpenAI"),
                    "response should mention provider: {message}"
                );
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // Wait for spawn_blocking audit write to complete
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Verify BudgetOverrun event was written to audit log
        assert!(audit_path.exists(), "audit log should be created");
        let content = std::fs::read_to_string(&audit_path).expect("read audit");
        let parsed: ThreatEvent = serde_json::from_str(content.trim()).expect("parse event");
        assert_eq!(parsed.category, ThreatCategory::BudgetOverrun);
        assert_eq!(parsed.level, ThreatLevel::Critical);
        assert_eq!(parsed.action_taken, Action::Alerted);
        assert!(
            parsed.description.contains("session"),
            "description should mention session: {}",
            parsed.description
        );
        assert!(
            parsed.source_path.to_string_lossy().starts_with("budget:"),
            "source_path should start with budget:"
        );
    }

    #[tokio::test]
    async fn record_usage_no_audit_when_within_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        std::fs::create_dir_all(&log_dir).expect("create log dir");
        let audit_path = log_dir.join("audit.log");

        // No limits set — unlimited budget
        let config = sanctum_types::config::BudgetConfig {
            default_session: None,
            default_daily: None,
            alert_at_percent: 75,
            ..Default::default()
        };
        let tracker = BudgetTracker::new(&config);
        let shared = Arc::new(Mutex::new(tracker));

        let _ = handle_record_usage(
            &shared,
            None,
            "openai",
            "gpt-4o",
            1000,
            500,
            0,
            0,
            0,
            0,
            &audit_path,
        )
        .await;

        // No audit log should be created
        assert!(
            !audit_path.exists(),
            "no audit log should be created when within budget"
        );
    }

    #[tokio::test]
    async fn check_budget_blocks_when_exceeded() {
        let config = sanctum_types::config::BudgetConfig {
            default_session: Some(sanctum_types::config::BudgetAmount { cents: 100 }),
            ..Default::default()
        };
        let shared = Arc::new(Mutex::new(BudgetTracker::new(&config)));

        let allowed_resp = handle_check_budget(&shared, &config, "anthropic", None, 50, 50).await;
        assert!(matches!(
            allowed_resp,
            IpcResponse::BudgetCheck { allowed: true, .. }
        ));

        let blocked_resp = handle_check_budget(&shared, &config, "anthropic", None, 100, 100).await;
        assert!(matches!(
            blocked_resp,
            IpcResponse::BudgetCheck {
                allowed: false,
                reason: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn resolve_threat_accepts_allowlist_action() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = write_events_to_audit_log(dir.path(), 1);
        let events = read_audit_events(&paths, 10);
        let id = events[0].threat_id();
        let quarantine =
            sanctum_sentinel::pth::quarantine::Quarantine::new(dir.path().join("quarantine"));

        let resp = handle_resolve_threat(&paths, &quarantine, &id, "allowlist", "approved pkg");
        assert!(matches!(resp, IpcResponse::Ok { .. }));

        // Should now be excluded from unresolved threats
        let list_resp = handle_list_threats(&paths, None, None);
        assert!(matches!(
            list_resp,
            IpcResponse::ThreatList { threats, .. } if threats.is_empty()
        ));
    }

    #[test]
    fn list_threats_not_truncated_when_under_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = write_events_to_audit_log(dir.path(), 10);
        let response = handle_list_threats(&paths, None, None);
        match response {
            IpcResponse::ThreatList { threats, truncated } => {
                assert_eq!(threats.len(), 10);
                assert!(
                    !truncated,
                    "truncated should be false when items are under the limit"
                );
            }
            other => panic!("expected ThreatList, got {other:?}"),
        }
    }
}

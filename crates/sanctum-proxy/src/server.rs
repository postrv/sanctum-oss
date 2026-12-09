//! Proxy server lifecycle management and end-to-end connection dispatch.
//!
//! Manages the TCP listener (localhost-only), connection concurrency limiting,
//! accept loop resilience, and real async connection handling supporting:
//! - **Transparent HTTPS `CONNECT` TLS MITM** (primary mode) + port-restricted blind tunneling
//! - **Direct HTTP Gateway** (`POST /v1/chat/completions`, `POST /v1/messages`,
//!   `POST /openai/...`, `POST /anthropic/...`, `POST /google/...`, etc.) on the same port
//!   when `ProxyMode::Gateway` or `ProxyMode::Both` is enabled.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sanctum_budget::BudgetTracker;
use sanctum_types::config::{BudgetConfig, ProxyConfig, ProxyMode};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::ca::CaIdentity;
use crate::connect::{
    blind_tunnel_validated, determine_action_with_config, format_http_response_with_conn,
    mitm_intercept_validated, parse_connect_authority, read_http_request_buffered,
    resolve_and_validate, resolve_with_policy, should_keep_alive, ConnectAction, ConnectState,
};
use crate::error::ProxyError;
use crate::handler::{
    build_shared_client_with_timeout, error_response, handle_request_stream, DaemonIpcSync,
    HandledResponse, HandlerState, ProxyRequest,
};
use crate::provider::{identify_host_with_config, Provider, ResolvedHost};

/// Default maximum concurrent connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// The proxy server.
#[derive(Debug)]
pub struct ProxyServer {
    /// TCP listener bound to localhost.
    listener: TcpListener,
    /// Concurrency limiter.
    semaphore: Arc<Semaphore>,
    /// Shared handler state for all connections.
    state: HandlerState,
    /// Optional CONNECT / MITM state (holds the CA identity and site cert cache).
    connect_state: Option<ConnectState>,
}

impl ProxyServer {
    /// Create a new proxy server bound to the given localhost address.
    ///
    /// Automatically loads the default Sanctum CA from `WellKnownPaths` if present
    /// on disk; callers may also provide or override a CA via [`Self::bind_with_ca`]
    /// or [`Self::with_ca`].
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::NonLocalhostBind` if the address is not localhost.
    /// Returns `ProxyError::Bind` if the TCP listener cannot be created.
    /// Returns `ProxyError::Upstream` if the shared HTTP client cannot be built.
    pub async fn bind(
        addr: &str,
        budget_tracker: BudgetTracker,
        budget_config: BudgetConfig,
        proxy_config: ProxyConfig,
    ) -> Result<Self, ProxyError> {
        let mut server =
            Self::bind_inner(addr, budget_tracker, budget_config, proxy_config, None).await?;

        // Best-effort auto-load of installed Sanctum CA for MITM mode if files exist.
        if let Some(paths) = sanctum_types::paths::WellKnownPaths::detect() {
            let cert_path = crate::ca::default_cert_path(&paths.data_dir);
            let key_path = crate::ca::default_key_path(&paths.data_dir);
            if cert_path.exists() && key_path.exists() {
                if let Ok(ca) = crate::ca::load_ca(&cert_path, &key_path) {
                    server = server.with_ca(ca);
                }
            }
        }

        Ok(server)
    }

    /// Create a new proxy server bound to localhost with an explicit [`CaIdentity`]
    /// for transparent HTTPS `CONNECT` TLS MITM interception.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError` if binding or HTTP client creation fails.
    pub async fn bind_with_ca(
        addr: &str,
        budget_tracker: BudgetTracker,
        budget_config: BudgetConfig,
        proxy_config: ProxyConfig,
        ca: CaIdentity,
    ) -> Result<Self, ProxyError> {
        Self::bind_inner(addr, budget_tracker, budget_config, proxy_config, Some(ca)).await
    }

    async fn bind_inner(
        addr: &str,
        budget_tracker: BudgetTracker,
        budget_config: BudgetConfig,
        proxy_config: ProxyConfig,
        ca: Option<CaIdentity>,
    ) -> Result<Self, ProxyError> {
        validate_localhost(addr)?;

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| ProxyError::Bind {
                addr: addr.to_owned(),
                source,
            })?;

        if !listener.local_addr()?.ip().is_loopback() {
            return Err(ProxyError::NonLocalhostBind {
                addr: addr.to_owned(),
            });
        }

        let client = build_shared_client_with_timeout(proxy_config.upstream_timeout_secs)?;
        let state = HandlerState::new(client, budget_tracker, budget_config, proxy_config);
        let connect_state = ca.map(|identity| ConnectState::new(state.clone(), identity));
        let semaphore = Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS));

        Ok(Self {
            listener,
            semaphore,
            state,
            connect_state,
        })
    }

    /// Apply the resolved proxy egress, CEL and daemon failure policies to all listeners.
    ///
    /// # Errors
    ///
    /// Returns an error if a custom secret pattern cannot be compiled.
    pub fn with_policy(
        mut self,
        config: &sanctum_types::config::SanctumConfig,
    ) -> Result<Self, ProxyError> {
        self.state.egress_policy = Arc::new(crate::egress::EgressPolicy::compile(config)?);
        if let Some(cs) = &mut self.connect_state {
            cs.handler = self.state.clone();
        }
        Ok(self)
    }

    /// Attach or replace the CA identity used for HTTPS `CONNECT` TLS MITM.
    #[must_use]
    pub fn with_ca(mut self, ca: CaIdentity) -> Self {
        self.connect_state = Some(ConnectState::new(self.state.clone(), ca));
        self
    }

    /// Attach a custom [`ConnectState`] (e.g., with test upstream TLS/address overrides).
    #[must_use]
    pub fn with_connect_state(mut self, connect_state: ConnectState) -> Self {
        self.state = connect_state.handler.clone();
        self.connect_state = Some(connect_state);
        self
    }

    /// Attach a daemon IPC sync hook for shared multi-process budget enforcement.
    #[must_use]
    pub fn with_daemon_sync(mut self, sync: DaemonIpcSync) -> Self {
        self.state = self.state.with_daemon_sync(sync);
        if let Some(ref mut cs) = self.connect_state {
            cs.handler = self.state.clone();
        }
        self
    }

    /// Attach a local budget state persistence path for offline fallback durability.
    #[must_use]
    pub fn with_state_file(mut self, path: PathBuf) -> Self {
        self.state = self.state.with_state_file(path);
        if let Some(ref mut cs) = self.connect_state {
            cs.handler = self.state.clone();
        }
        self
    }

    /// Attach upstream base-URL overrides for the registry-boundary package firewall (tests).
    #[must_use]
    pub fn with_registry_override(
        mut self,
        override_cfg: crate::registry_firewall::RegistryUpstreamOverride,
    ) -> Self {
        self.state = self.state.with_registry_override(override_cfg);
        if let Some(ref mut cs) = self.connect_state {
            cs.handler = self.state.clone();
        }
        self
    }

    /// Borrow the shared [`HandlerState`].
    #[must_use]
    pub const fn state(&self) -> &HandlerState {
        &self.state
    }

    /// Return the local address the server is listening on.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::Io` if the local address cannot be determined.
    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        self.listener.local_addr().map_err(ProxyError::Io)
    }

    /// Run the accept loop indefinitely.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError` only if the listener cannot be used.
    pub async fn run(self) -> Result<(), ProxyError> {
        self.run_until(std::future::pending()).await
    }

    /// Run the accept loop until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError` only if the listener fails irrecoverably.
    pub async fn run_until<F>(self, shutdown: F) -> Result<(), ProxyError>
    where
        F: Future<Output = ()>,
    {
        tracing::info!(
            addr = %self.listener.local_addr().unwrap_or_else(|_|
                SocketAddr::from(([127, 0, 0, 1], 0))
            ),
            mode = ?self.state.proxy_config.mode,
            max_connections = DEFAULT_MAX_CONNECTIONS,
            mitm_ca_loaded = self.connect_state.is_some(),
            "proxy server listening"
        );

        tokio::pin!(shutdown);
        // A single verified npm tarball can occupy 64 MiB until its client has read it.
        let registry_slots = Arc::new(Semaphore::new(4));
        let mut connections = tokio::task::JoinSet::new();

        loop {
            let accept_res = tokio::select! {
                () = &mut shutdown => {
                    break;
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                res = self.listener.accept() => res,
            };

            let (mut stream, peer_addr) = match accept_res {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed, retrying after backoff");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };

            let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
                tracing::warn!(peer = %peer_addr, "connection limit reached, sending 503");
                let resp = format_http_response_with_conn(
                    503,
                    &[("content-type".to_owned(), "application/json".to_owned())],
                    br#"{"error":{"type":"overloaded","message":"proxy connection limit reached"}}"#,
                    false,
                );
                let _ = stream.write_all(&resp).await;
                drop(stream);
                continue;
            };

            let state = self.state.clone();
            let connect_state = self.connect_state.clone();
            let local_port = self
                .listener
                .local_addr()
                .map_or(state.proxy_config.listen_port, |a| a.port());

            let registry_slots = Arc::clone(&registry_slots);
            connections.spawn(async move {
                let _permit = permit;
                if let Err(e) = handle_connection(
                    state,
                    connect_state,
                    stream,
                    peer_addr,
                    local_port,
                    &registry_slots,
                )
                .await
                {
                    tracing::debug!(peer = %peer_addr, error = %e, "connection closed with error");
                }
            });
        }
        if tokio::time::timeout(Duration::from_secs(5), async {
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tracing::warn!("proxy shutdown deadline reached with active connections");
        }
        Ok(())
    }
}

/// Handle a single accepted TCP connection end-to-end.
///
/// Dispatches:
/// - `CONNECT host:port HTTP/1.1` -> SSRF/port validation BEFORE `200 Connection Established`,
///   followed by transparent TLS MITM interception or blind TCP tunnel relay.
/// - Direct HTTP Gateway requests (`GET`/`POST`/etc.) -> provider/path routing,
///   budget enforcement, credential redaction, and HTTP/1.1 Keep-Alive loop.
#[allow(clippy::too_many_lines)]
async fn handle_connection(
    state: HandlerState,
    connect_state: Option<ConnectState>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_port: u16,
    registry_slots: &Semaphore,
) -> Result<(), ProxyError> {
    let idle_timeout = Duration::from_secs(state.proxy_config.idle_timeout_secs.max(1));
    let max_body_size = state.proxy_config.max_response_body_bytes;
    let mut read_buf = Vec::with_capacity(4096);

    loop {
        let parsed = match read_http_request_buffered(
            &mut stream,
            &mut read_buf,
            idle_timeout,
            max_body_size,
        )
        .await
        {
            Ok(Some(req)) => req,
            Ok(None) => return Ok(()),
            Err(e) => {
                let err_resp = error_response(&e);
                let bytes = format_http_response_with_conn(
                    err_resp.status,
                    &err_resp.headers,
                    &err_resp.body,
                    false,
                );
                let _ = stream.write_all(&bytes).await;
                let _ = stream.flush().await;
                return Err(e);
            }
        };

        let (method, path, query, headers, body, http_version) = parsed;

        // ---- Branch 1: HTTPS CONNECT (MITM or Blind Tunnel) ----
        if method.eq_ignore_ascii_case("CONNECT") {
            if state.proxy_config.mode == ProxyMode::Gateway {
                let err = ProxyError::MethodNotAllowed {
                    method: "CONNECT (proxy mode is gateway-only)".to_owned(),
                };
                write_proxy_error(&mut stream, &err, false).await;
                return Ok(());
            }

            let authority = if path.contains(':') {
                path.clone()
            } else {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or(path)
            };

            let (raw_host, port) = match parse_connect_authority(&authority) {
                Ok(hp) => hp,
                Err(e) => {
                    write_proxy_error(&mut stream, &e, false).await;
                    return Ok(());
                }
            };

            if let Err(e) = state.egress_policy.check_connect(&raw_host, port) {
                write_proxy_error(&mut stream, &e, false).await;
                return Ok(());
            }

            let action = match determine_action_with_config(&raw_host, port, &state.proxy_config) {
                Ok(act) => act,
                Err(e) => {
                    write_proxy_error(&mut stream, &e, false).await;
                    return Ok(());
                }
            };

            match action {
                ConnectAction::MitmIntercept { host, port } => {
                    let Some(cs) = connect_state else {
                        let err = ProxyError::CaGeneration {
                            reason: "MITM CA not loaded; run `sanctum proxy install-ca`".to_owned(),
                        };
                        write_proxy_error(&mut stream, &err, false).await;
                        return Ok(());
                    };

                    let Some(resolved) = identify_host_with_config(&host, &state.proxy_config)
                    else {
                        let err = ProxyError::InvalidPath {
                            reason: format!("unknown intercepted host: {host}"),
                        };
                        write_proxy_error(&mut stream, &err, false).await;
                        return Ok(());
                    };

                    // SECURITY: Validate DNS & SSRF BEFORE sending `200 Connection Established`!
                    let validated_addrs = if let Some(override_addr) = cs.upstream_addr_override {
                        vec![override_addr]
                    } else {
                        match resolve_with_policy(
                            &resolved.normalized_host,
                            port,
                            resolved.allow_private_ip,
                        )
                        .await
                        {
                            Ok(addrs) => addrs,
                            Err(e) => {
                                write_proxy_error(&mut stream, &e, false).await;
                                return Ok(());
                            }
                        }
                    };

                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .map_err(ProxyError::Io)?;
                    stream.flush().await.map_err(ProxyError::Io)?;

                    return mitm_intercept_validated(
                        stream,
                        &resolved,
                        port,
                        &validated_addrs,
                        &cs,
                    )
                    .await;
                }
                ConnectAction::BlindTunnel { host, port } => {
                    // SECURITY: Validate DNS & SSRF BEFORE sending `200 Connection Established`!
                    let validated_addrs = match resolve_and_validate(&host, port).await {
                        Ok(addrs) => addrs,
                        Err(e) => {
                            write_proxy_error(&mut stream, &e, false).await;
                            return Ok(());
                        }
                    };

                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .map_err(ProxyError::Io)?;
                    stream.flush().await.map_err(ProxyError::Io)?;

                    return blind_tunnel_validated(stream, &host, port, &validated_addrs).await;
                }
            }
        }

        // ---- Branch 2: Direct HTTP Gateway Request ----
        let keep_alive = should_keep_alive(&http_version, &headers);

        // Local health check endpoint works in all modes.
        if method == "GET" && path == "/health" {
            let bytes = format_http_response_with_conn(
                200,
                &[("content-type".to_owned(), "application/json".to_owned())],
                br#"{"status":"ok"}"#,
                keep_alive,
            );
            stream.write_all(&bytes).await.map_err(ProxyError::Io)?;
            stream.flush().await.map_err(ProxyError::Io)?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        // Local Registry-Boundary Package Firewall (`/registry/npm/...`, `/registry/pypi/...`)
        // works in all proxy modes without expanding MITM CA NameConstraints.
        if path.starts_with("/registry/") {
            let Ok(Ok(_permit)) =
                tokio::time::timeout(idle_timeout, registry_slots.acquire()).await
            else {
                stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                return Ok(());
            };
            let response = crate::registry_firewall::handle_registry_request(
                &state, &method, &path, local_port,
            )
            .await
            .unwrap_or_else(|err| error_response(&err));
            let head = crate::connect::format_response_head(
                response.status,
                &response.headers,
                response.body.len(),
                Some(keep_alive),
            );
            tokio::time::timeout(idle_timeout, async {
                stream.write_all(&head).await?;
                if !method.eq_ignore_ascii_case("HEAD") {
                    stream.write_all(&response.body).await?;
                }
                stream.flush().await
            })
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "registry response write timed out",
                )
            })??;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        if state.proxy_config.mode == ProxyMode::Mitm {
            let err = ProxyError::MethodNotAllowed {
                method: format!(
                    "{method} (direct HTTP gateway requests require proxy mode = \"gateway\" or \"both\")"
                ),
            };
            write_proxy_error(&mut stream, &err, keep_alive).await;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        let target = match resolve_gateway_target(
            &path,
            &headers,
            &state.proxy_config,
            &state.budget_config,
        ) {
            Ok(t) => t,
            Err(e) => {
                write_proxy_error(&mut stream, &e, keep_alive).await;
                if !keep_alive {
                    return Ok(());
                }
                continue;
            }
        };

        // SSRF check on gateway upstream host (unless explicitly allowed private IP).
        let (pinned_handler, upstream_port, upstream_scheme) = if let Some(ref cs) = connect_state {
            if let Some(override_addr) = cs.upstream_addr_override {
                let mut builder = crate::handler::upstream_client_builder(
                    state.proxy_config.upstream_timeout_secs,
                )
                .resolve_to_addrs(&target.resolved.normalized_host, &[override_addr]);
                if let Some(ref ca_pem) = cs.upstream_extra_ca_pem {
                    if let Ok(cert) = reqwest::Certificate::from_pem(ca_pem) {
                        builder = builder.add_root_certificate(cert);
                    }
                }
                let client = builder.build().map_err(|_| {
                    ProxyError::Upstream("failed to build gateway client".to_owned())
                })?;
                (
                    state.with_client(client),
                    Some(override_addr.port()),
                    cs.upstream_scheme_override.clone(),
                )
            } else {
                build_validated_gateway_handler(&state, &target).await?
            }
        } else {
            build_validated_gateway_handler(&state, &target).await?
        };

        let proxy_req = ProxyRequest {
            method,
            path: target.rewritten_path,
            query,
            headers,
            content_length: Some(body.len() as u64),
            body,
            provider: target.resolved.provider,
            upstream_host: Some(target.resolved.normalized_host),
            upstream_port: upstream_port.or(target.port),
            upstream_scheme: upstream_scheme.or(Some(target.scheme)),
            budget_provider_override: Some(target.resolved.budget_provider),
            provider_name_override: Some(target.resolved.provider_name),
            api_format_override: Some(target.resolved.dialect),
        };

        match handle_request_stream(&pinned_handler, proxy_req).await {
            Ok(HandledResponse::Buffered(resp)) => {
                let response_bytes = format_http_response_with_conn(
                    resp.status,
                    &resp.headers,
                    &resp.body,
                    keep_alive,
                );
                stream
                    .write_all(&response_bytes)
                    .await
                    .map_err(ProxyError::Io)?;
                stream.flush().await.map_err(ProxyError::Io)?;
            }
            Ok(HandledResponse::Streaming(streaming)) => {
                streaming.stream_to(&mut stream, keep_alive).await?;
            }
            Err(ref e) => {
                tracing::debug!(peer = %peer_addr, error = %e, "gateway request rejected");
                let err_resp = error_response(e);
                let response_bytes = format_http_response_with_conn(
                    err_resp.status,
                    &err_resp.headers,
                    &err_resp.body,
                    keep_alive,
                );
                stream
                    .write_all(&response_bytes)
                    .await
                    .map_err(ProxyError::Io)?;
                stream.flush().await.map_err(ProxyError::Io)?;
            }
        }

        if !keep_alive {
            return Ok(());
        }
    }
}

/// Write a formatted JSON error response on a raw TCP stream.
async fn write_proxy_error(stream: &mut TcpStream, err: &ProxyError, keep_alive: bool) {
    let err_resp = error_response(err);
    let bytes = format_http_response_with_conn(
        err_resp.status,
        &err_resp.headers,
        &err_resp.body,
        keep_alive,
    );
    let _ = stream.write_all(&bytes).await;
    let _ = stream.flush().await;
}

/// Resolved destination for a direct HTTP Gateway request.
struct GatewayTarget {
    resolved: ResolvedHost,
    rewritten_path: String,
    scheme: String,
    port: Option<u16>,
}

/// Resolve a gateway HTTP request to its upstream provider, host, and rewritten path.
fn resolve_gateway_target(
    path: &str,
    headers: &[(String, String)],
    proxy_config: &ProxyConfig,
    budget_config: &BudgetConfig,
) -> Result<GatewayTarget, ProxyError> {
    // 1. Explicit provider prefix routes (e.g. `/openai/v1/chat/completions`, `/anthropic/v1/messages`).
    let prefixes: &[(&str, Provider)] = &[
        ("/openai/", Provider::OpenAi),
        ("/anthropic/", Provider::Anthropic),
        ("/google/", Provider::Google),
        ("/xai/", Provider::XAi),
        ("/deepseek/", Provider::DeepSeek),
        ("/groq/", Provider::Groq),
        ("/mistral/", Provider::Mistral),
        ("/cohere/", Provider::Cohere),
        ("/openrouter/", Provider::OpenRouter),
    ];

    for (prefix, provider) in prefixes {
        if let Some(rest) = path.strip_prefix(prefix) {
            let rewritten = format!("/{rest}");
            return build_gateway_target(*provider, rewritten, budget_config, proxy_config);
        }
    }

    // 2. Direct SDK path heuristics (zero prefix needed when setting OPENAI_BASE_URL / ANTHROPIC_BASE_URL).
    let has_anthropic_headers = headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("anthropic-version") || k.eq_ignore_ascii_case("x-api-key")
    });

    if path.starts_with("/v1/messages") || (has_anthropic_headers && path.starts_with("/v1/")) {
        return build_gateway_target(
            Provider::Anthropic,
            path.to_owned(),
            budget_config,
            proxy_config,
        );
    }

    if path.starts_with("/v1beta/models/")
        || path.contains(":generateContent")
        || path.contains(":streamGenerateContent")
    {
        return build_gateway_target(
            Provider::Google,
            path.to_owned(),
            budget_config,
            proxy_config,
        );
    }

    if path.starts_with("/v1/chat/completions")
        || path.starts_with("/v1/responses")
        || path.starts_with("/v1/embeddings")
        || path.starts_with("/v1/completions")
        || path.starts_with("/v1/models")
    {
        return build_gateway_target(
            Provider::OpenAi,
            path.to_owned(),
            budget_config,
            proxy_config,
        );
    }

    // 3. Fallback: check `Host` header against known / custom intercepted hosts.
    if let Some((_, host_hdr)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")) {
        let host_only = host_hdr.split(':').next().unwrap_or(host_hdr);
        if let Some(resolved) = identify_host_with_config(host_only, proxy_config) {
            return Ok(GatewayTarget {
                resolved,
                rewritten_path: path.to_owned(),
                scheme: "https".to_owned(),
                port: Some(443),
            });
        }
    }

    Err(ProxyError::InvalidPath {
        reason: format!("unable to route gateway path: {path}"),
    })
}

/// Build a [`GatewayTarget`] applying any configured `[budgets.providers.<key>].base_url`.
fn build_gateway_target(
    provider: Provider,
    rewritten_path: String,
    budget_config: &BudgetConfig,
    proxy_config: &ProxyConfig,
) -> Result<GatewayTarget, ProxyError> {
    let budget_provider = provider.to_budget_provider();
    let config_key = budget_provider.config_key();
    let override_url = budget_config
        .providers
        .get(config_key)
        .and_then(|c| c.base_url.as_deref());
    let mut target = GatewayTarget {
        resolved: ResolvedHost {
            provider,
            budget_provider,
            provider_name: provider.display_name().to_owned(),
            dialect: provider.default_dialect().to_owned(),
            allow_private_ip: false,
            normalized_host: provider.hostname().to_owned(),
        },
        rewritten_path,
        scheme: "https".to_owned(),
        port: Some(443),
    };
    if let Some(base_url) = override_url {
        let invalid = || ProxyError::InvalidPath {
            reason: format!("invalid budgets.providers.{config_key}.base_url"),
        };
        let parsed = url::Url::parse(base_url).map_err(|_| invalid())?;
        if !matches!(parsed.scheme(), "https" | "http")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(invalid());
        }
        let host = parsed.host_str().ok_or_else(invalid)?;
        target.resolved.normalized_host = crate::provider::normalize_hostname(host);
        target.resolved.allow_private_ip =
            identify_host_with_config(host, proxy_config).is_some_and(|r| r.allow_private_ip);
        parsed.scheme().clone_into(&mut target.scheme);
        target.port = parsed.port_or_known_default();
        let prefix = parsed.path().trim_end_matches('/');
        if !prefix.is_empty() {
            // SDKs include the API version in their request path even when the
            // configured upstream base already ends with that version.
            let path = target.rewritten_path.trim_start_matches('/');
            let (first, rest) = path.split_once('/').unwrap_or((path, ""));
            target.rewritten_path = if prefix.rsplit('/').next() == Some(first) {
                if rest.is_empty() {
                    prefix.to_owned()
                } else {
                    format!("{prefix}/{rest}")
                }
            } else {
                format!("{prefix}{}", target.rewritten_path)
            };
        }
    }
    Ok(target)
}

/// Resolve and SSRF-validate a gateway target and build a DNS-pinned `HandlerState`.
async fn build_validated_gateway_handler(
    state: &HandlerState,
    target: &GatewayTarget,
) -> Result<(HandlerState, Option<u16>, Option<String>), ProxyError> {
    let default_port = if target.scheme == "http" { 80 } else { 443 };
    let port = target.port.unwrap_or(default_port);

    let validated_addrs = resolve_with_policy(
        &target.resolved.normalized_host,
        port,
        target.resolved.allow_private_ip,
    )
    .await?;

    let builder = crate::handler::upstream_client_builder(state.proxy_config.upstream_timeout_secs)
        .resolve_to_addrs(&target.resolved.normalized_host, &validated_addrs);
    let client = builder
        .build()
        .map_err(|_| ProxyError::Upstream("failed to build gateway client".to_owned()))?;

    Ok((
        state.with_client(client),
        Some(port),
        Some(target.scheme.clone()),
    ))
}

/// Validate that the given address string refers to localhost.
fn validate_localhost(addr: &str) -> Result<(), ProxyError> {
    let host = addr.find(']').map_or_else(
        || addr.rfind(':').map_or(addr, |colon_pos| &addr[..colon_pos]),
        |bracket_end| &addr[..=bracket_end],
    );

    let host_clean = host.trim_start_matches('[').trim_end_matches(']');

    let is_localhost =
        host_clean == "127.0.0.1" || host_clean == "::1" || host_clean == "localhost";

    if !is_localhost {
        return Err(ProxyError::NonLocalhostBind {
            addr: addr.to_owned(),
        });
    }

    Ok(())
}

/// Return the current number of available connection permits.
#[must_use]
pub fn available_permits(semaphore: &Semaphore) -> usize {
    semaphore.available_permits()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::handler::build_shared_client;

    #[test]
    fn test_validate_localhost() {
        assert!(validate_localhost("127.0.0.1:8080").is_ok());
        assert!(validate_localhost("[::1]:8080").is_ok());
        assert!(validate_localhost("localhost:8080").is_ok());
        assert!(matches!(
            validate_localhost("0.0.0.0:8080").unwrap_err(),
            ProxyError::NonLocalhostBind { .. }
        ));
        assert!(validate_localhost("192.168.1.1:8080").is_err());
    }

    #[test]
    fn test_gateway_routing_heuristics() {
        let proxy_cfg = ProxyConfig::default();
        let budget_cfg = BudgetConfig::default();

        let t1 =
            resolve_gateway_target("/v1/chat/completions", &[], &proxy_cfg, &budget_cfg).unwrap();
        assert_eq!(t1.resolved.provider, Provider::OpenAi);
        assert_eq!(t1.rewritten_path, "/v1/chat/completions");

        let t2 = resolve_gateway_target("/v1/messages", &[], &proxy_cfg, &budget_cfg).unwrap();
        assert_eq!(t2.resolved.provider, Provider::Anthropic);

        let t3 = resolve_gateway_target(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            &[],
            &proxy_cfg,
            &budget_cfg,
        )
        .unwrap();
        assert_eq!(t3.resolved.provider, Provider::Google);

        let t4 = resolve_gateway_target("/xai/v1/chat/completions", &[], &proxy_cfg, &budget_cfg)
            .unwrap();
        assert_eq!(t4.resolved.provider, Provider::XAi);
        assert_eq!(t4.rewritten_path, "/v1/chat/completions");
    }

    #[test]
    fn gateway_base_url_preserves_prefix_and_rejects_invalid_configuration() {
        let proxy = ProxyConfig::default();
        let mut budget = BudgetConfig::default();
        let provider = sanctum_types::config::ProviderBudgetConfig {
            base_url: Some("https://llm.example/api/v1".into()),
            ..Default::default()
        };
        budget.providers.insert("openai".into(), provider);
        let target = resolve_gateway_target("/openai/v1/responses", &[], &proxy, &budget).unwrap();
        assert_eq!(target.rewritten_path, "/api/v1/responses");
        assert_eq!(target.resolved.normalized_host, "llm.example");
        budget.providers.get_mut("openai").unwrap().base_url = Some("invalid".into());
        assert!(resolve_gateway_target("/openai/v1/responses", &[], &proxy, &budget).is_err());
    }

    #[tokio::test]
    async fn test_server_bind_localhost_and_reject_non_localhost() {
        let config = BudgetConfig::default();
        let proxy_config = ProxyConfig::default();
        let tracker = BudgetTracker::new(&config);

        let server =
            ProxyServer::bind("127.0.0.1:0", tracker, config.clone(), proxy_config.clone())
                .await
                .unwrap();
        assert_eq!(
            server.local_addr().unwrap().ip(),
            std::net::Ipv4Addr::LOCALHOST
        );

        let err = ProxyServer::bind(
            "0.0.0.0:0",
            BudgetTracker::new(&config),
            config,
            proxy_config,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProxyError::NonLocalhostBind { .. }));
    }

    #[test]
    fn test_handler_state_is_clone() {
        let config = BudgetConfig::default();
        let proxy_config = ProxyConfig::default();
        let tracker = BudgetTracker::new(&config);
        let client = build_shared_client().unwrap();

        let state = HandlerState::new(client, tracker, config, proxy_config);
        let cloned = state.clone();
        drop(cloned);
        drop(state);
    }

    #[test]
    fn test_connection_limit_semaphore() {
        let semaphore = Arc::new(Semaphore::new(2));
        let p1 = semaphore.clone().try_acquire_owned().unwrap();
        let p2 = semaphore.clone().try_acquire_owned().unwrap();
        assert!(semaphore.clone().try_acquire_owned().is_err());
        assert_eq!(available_permits(&semaphore), 0);
        drop(p1);
        assert_eq!(available_permits(&semaphore), 1);
        drop(p2);
    }
}

//! HTTP request handler for the proxy.
//!
//! Each intercepted request passes through this module which:
//! 1. Validates the request path (SSRF prevention)
//! 2. Enforces request body size limits
//! 3. Checks budget (via daemon IPC with local tracker fallback) and model allowlist
//!    (including Gemini/Vertex URL path model extraction)
//! 4. Redacts credentials from request bodies and injects `stream_options.include_usage`
//!    for `OpenAI`-compatible streaming chat requests
//! 5. Forwards the request upstream with clean compression handling
//! 6. Extracts and records detailed token usage (including cache & thinking tokens)
//!    before releasing the per-provider `PendingCostGuard`
//! 7. Redacts credentials from response headers and bodies (using overlap-aware
//!    SSE delta redaction for streams, and preserving binary non-UTF-8 payloads)
//! 8. Strips hop-by-hop and duplicate `content-length` headers from responses

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dashmap::DashMap;
use sanctum_budget::{
    check_budget_with_pending, is_model_allowed, is_model_allowed_for_name, BudgetTracker,
    EnforcementResult, Provider as BudgetProvider, TokenUsage,
};
use sanctum_firewall::redaction::redact_credentials;
use sanctum_types::config::{BudgetConfig, ProxyConfig};
use sanctum_types::ipc::{read_frame, write_frame, IpcCommand, IpcMessage, IpcResponse};
use sanctum_types::ipc_transport::{connect_async, IpcEndpoint};

use crate::error::ProxyError;
use crate::provider::Provider;
use crate::routing::{resolve_upstream, resolve_upstream_for_host};

/// Default maximum request body size (10 MB).
pub const DEFAULT_MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;

#[cfg(test)]
/// Default pending cost estimate used in pending-guard unit tests (100 cents).
const PENDING_COST_ESTIMATE: u64 = 100;

/// Output cap forwarded on supported generation endpoints with a blocking limit and omitted
/// `max_tokens` / `max_completion_tokens` / `max_output_tokens`.
const DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS: u64 = 16_384;

/// Default timeout for daemon IPC budget sync calls.
const DAEMON_IPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Headers that must not be forwarded in responses (hop-by-hop).
const HOP_BY_HOP_RESPONSE_HEADERS: &[&str] = &[
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "trailer",
    "te",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Binary `Content-Type` prefixes that must NEVER be passed through `from_utf8_lossy`.
const BINARY_CONTENT_TYPE_PREFIXES: &[&str] = &[
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/zstd",
    "application/wasm",
    "application/protobuf",
    "application/grpc",
];

/// Check whether a response header name is safe to forward to the client.
///
/// Hop-by-hop headers are specific to the connection between the proxy
/// and the upstream server and must not be forwarded to the client.
#[must_use]
pub fn is_forwardable_response_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !HOP_BY_HOP_RESPONSE_HEADERS.contains(&lower.as_str())
}

/// Optional IPC client for syncing budget checks and token usage with `sanctum-daemon`.
///
/// Falls back transparently to the local locked [`BudgetTracker`] (with immediate
/// atomic disk persistence when configured) if the daemon is offline or unreachable.
#[derive(Debug, Clone)]
pub struct DaemonIpcSync {
    /// IPC endpoint (Unix domain socket or Windows named pipe).
    pub endpoint: IpcEndpoint,
    /// Directory containing the daemon's `auth_token` file.
    pub auth_data_dir: Option<PathBuf>,
    /// Per-call IPC timeout.
    pub timeout: Duration,
}

impl DaemonIpcSync {
    /// Create a new daemon IPC sync client for the given endpoint and optional auth directory.
    #[must_use]
    pub const fn new(endpoint: IpcEndpoint, auth_data_dir: Option<PathBuf>) -> Self {
        Self {
            endpoint,
            auth_data_dir,
            timeout: DAEMON_IPC_TIMEOUT,
        }
    }

    /// Send a single authenticated IPC command to the daemon, returning `None` if offline.
    async fn send(&self, command: IpcCommand) -> Option<IpcResponse> {
        let auth_token = self
            .auth_data_dir
            .as_deref()
            .and_then(|dir| sanctum_types::auth::read_token(dir).ok());

        let msg = IpcMessage {
            command,
            auth_token,
        };
        let payload = serde_json::to_vec(&msg).ok()?;

        let fut = async {
            let mut stream = connect_async(&self.endpoint).await.ok()?;
            write_frame(&mut stream, &payload).await.ok()?;
            let resp_bytes = read_frame(&mut stream).await.ok()?;
            serde_json::from_slice::<IpcResponse>(&resp_bytes).ok()
        };

        tokio::time::timeout(self.timeout, fut).await.ok().flatten()
    }

    /// Query the daemon for a pre-request budget check verdict.
    ///
    /// Returns `None` if the daemon is unreachable or returned an unexpected response,
    /// signalling the caller to fall back to the local tracker.
    pub async fn check_budget(
        &self,
        provider: &str,
        model: Option<&str>,
        estimated_cents: u64,
    ) -> Option<EnforcementResult> {
        self.check_budget_with_pending(provider, model, estimated_cents, estimated_cents)
            .await
            .map(|(decision, _)| decision)
    }

    async fn check_budget_with_pending(
        &self,
        provider: &str,
        model: Option<&str>,
        estimated_cents: u64,
        total_estimated_cents: u64,
    ) -> Option<(EnforcementResult, bool)> {
        let cmd = IpcCommand::CheckBudget {
            provider: provider.to_owned(),
            model: model.map(str::to_owned),
            estimated_cents,
            total_estimated_cents: Some(total_estimated_cents),
        };
        match self.send(cmd).await? {
            IpcResponse::BudgetCheck {
                allowed,
                binding_limit,
                warning,
                reason,
                ..
            } => {
                let decision = if !allowed {
                    EnforcementResult::Blocked {
                        message: reason
                            .unwrap_or_else(|| format!("Budget limit exceeded for {provider}")),
                    }
                } else if let Some(msg) = warning {
                    EnforcementResult::Warning {
                        message: msg,
                        percent: 0,
                    }
                } else {
                    EnforcementResult::Allowed
                };
                Some((decision, binding_limit.unwrap_or(true)))
            }
            _ => Some((
                EnforcementResult::Blocked {
                    message: "daemon rejected budget check".to_owned(),
                },
                true,
            )),
        }
    }

    /// Report recorded token usage to the daemon. Returns `true` if accepted by the daemon.
    pub async fn record_usage(&self, usage: &TokenUsage) -> bool {
        self.record_usage_with_id(usage, None).await
    }

    async fn record_usage_with_id(&self, usage: &TokenUsage, usage_id: Option<&str>) -> bool {
        let cmd = IpcCommand::RecordUsage {
            usage_id: usage_id.map(str::to_owned),
            provider: usage.provider.config_key().to_owned(),
            model: usage.model.clone(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_creation_tokens: usage.cache_creation_tokens,
            cache_creation_1h_tokens: usage.cache_creation_1h_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            thinking_tokens: usage.thinking_tokens,
        };
        matches!(self.send(cmd).await, Some(IpcResponse::Ok { .. }))
    }
}

/// Shared state passed to the handler for each request.
#[derive(Clone, Debug)]
pub struct HandlerState {
    /// Shared HTTP client with configured timeouts and connection pooling.
    pub client: reqwest::Client,
    /// Budget tracker (mutex-protected for mutable access).
    pub budget_tracker: Arc<Mutex<BudgetTracker>>,
    /// Aggregate pending estimated cost across all providers (cents).
    pub pending_cost: Arc<AtomicU64>,
    /// Per-provider pending estimated costs (cents) so concurrent requests to one
    /// provider do not falsely starve other providers.
    pub pending_costs: Arc<DashMap<BudgetProvider, Arc<AtomicU64>>>,
    /// Budget configuration for model allowlist checks.
    pub budget_config: Arc<BudgetConfig>,
    /// Proxy configuration.
    pub proxy_config: Arc<ProxyConfig>,
    pub(crate) egress_policy: Arc<crate::egress::EgressPolicy>,
    /// Optional daemon IPC sync client for shared multi-process budget enforcement.
    pub daemon_sync: Option<Arc<DaemonIpcSync>>,
    /// Optional local budget state file path for immediate atomic persistence fallback.
    pub state_file: Option<Arc<PathBuf>>,
    // A ledger has one live reservation book. The OS releases this lock when its proxy exits.
    reservation_owner: Arc<Mutex<Option<std::fs::File>>>,
    /// Optional upstream base-URL overrides for registry-firewall testing.
    pub registry_override: Option<Arc<crate::registry_firewall::RegistryUpstreamOverride>>,
}

impl HandlerState {
    /// Construct a new `HandlerState` with per-provider pending cost tracking.
    #[must_use]
    pub fn new(
        client: reqwest::Client,
        budget_tracker: BudgetTracker,
        budget_config: BudgetConfig,
        proxy_config: ProxyConfig,
    ) -> Self {
        Self {
            client,
            budget_tracker: Arc::new(Mutex::new(budget_tracker)),
            pending_cost: Arc::new(AtomicU64::new(0)),
            pending_costs: Arc::new(DashMap::new()),
            budget_config: Arc::new(budget_config),
            proxy_config: Arc::new(proxy_config),
            egress_policy: Arc::default(),
            daemon_sync: None,
            state_file: None,
            reservation_owner: Arc::default(),
            registry_override: None,
        }
    }

    /// Attach upstream base-URL overrides for the registry-boundary package firewall (tests).
    #[must_use]
    pub fn with_registry_override(
        mut self,
        override_cfg: crate::registry_firewall::RegistryUpstreamOverride,
    ) -> Self {
        self.registry_override = Some(Arc::new(override_cfg));
        self
    }

    /// Attach a daemon IPC sync hook for shared budget enforcement.
    #[must_use]
    pub fn with_daemon_sync(mut self, sync: DaemonIpcSync) -> Self {
        self.daemon_sync = Some(Arc::new(sync));
        self
    }

    /// Attach a local budget state persistence path for offline fallback durability.
    #[must_use]
    pub fn with_state_file(mut self, path: PathBuf) -> Self {
        self.state_file = Some(Arc::new(path));
        self.reservation_owner = Arc::default();
        self
    }

    /// Clone this state substituting a per-connection DNS-pinned `reqwest::Client`.
    #[must_use]
    pub fn with_client(&self, client: reqwest::Client) -> Self {
        Self {
            client,
            ..self.clone()
        }
    }

    fn claim_reservation_book(&self) -> Result<(), ProxyError> {
        if let Some(path) = self.state_file.as_deref() {
            let mut owner = self
                .reservation_owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if owner.is_none() {
                *owner = Some(BudgetTracker::claim_proxy_ledger(path).map_err(|e| {
                    ProxyError::BudgetBlocked {
                        reason: e.to_string(),
                    }
                })?);
            }
        }
        Ok(())
    }

    /// Return (or initialize) the atomic pending-cost counter for a specific provider.
    #[must_use]
    pub fn provider_pending_counter(&self, provider: BudgetProvider) -> Arc<AtomicU64> {
        self.pending_costs
            .entry(provider)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .value()
            .clone()
    }

    /// Current pending cost (cents) for a specific provider.
    #[must_use]
    pub fn pending_cost_for(&self, provider: BudgetProvider) -> u64 {
        self.pending_costs
            .get(&provider)
            .map_or(0, |entry| entry.value().load(Ordering::SeqCst))
    }
}

/// RAII guard that increments a pending-cost counter on creation and guarantees
/// decrementing it **exactly once** — either explicitly via [`Self::defuse`]
/// (after actual spend is recorded) or automatically on [`Drop`] (for error /
/// panic / cancellation paths).
///
/// Prevents both TOCTOU double-spend AND monotonic pending-cost leaks.
struct PendingCostGuard {
    provider_counter: Arc<AtomicU64>,
    global_counter: Option<Arc<AtomicU64>>,
    amount: u64,
    released: bool,
}

impl PendingCostGuard {
    /// Reserve `amount` cents on both the per-provider counter and optional global counter.
    fn new(
        provider_counter: Arc<AtomicU64>,
        global_counter: Option<Arc<AtomicU64>>,
        amount: u64,
    ) -> Result<Self, ProxyError> {
        let add = |counter: &AtomicU64| {
            counter
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    n.checked_add(amount)
                })
                .map_err(|_| ProxyError::BudgetBlocked {
                    reason: "pending reservation amount exceeds ledger capacity".to_owned(),
                })
        };
        add(&provider_counter)?;
        if let Some(ref global) = global_counter {
            if let Err(error) = add(global) {
                provider_counter.fetch_sub(amount, Ordering::SeqCst);
                return Err(error);
            }
        }
        Ok(Self {
            provider_counter,
            global_counter,
            amount,
            released: false,
        })
    }

    /// Release the pending reservation now (e.g. right after actual usage has been recorded)
    /// and mark the guard so [`Drop`] will not decrement a second time.
    fn defuse(mut self) {
        self.release_once();
    }

    fn release_once(&mut self) {
        if !self.released {
            self.released = true;
            self.provider_counter
                .fetch_sub(self.amount, Ordering::SeqCst);
            if let Some(ref global) = self.global_counter {
                global.fetch_sub(self.amount, Ordering::SeqCst);
            }
        }
    }
}

impl Drop for PendingCostGuard {
    fn drop(&mut self) {
        self.release_once();
    }
}

/// A representation of an HTTP request for the handler.
pub struct ProxyRequest {
    /// The HTTP method (e.g., "GET", "POST").
    pub method: String,
    /// The request path (e.g., "/v1/chat/completions").
    pub path: String,
    /// Optional query string.
    pub query: Option<String>,
    /// Request headers as (name, value) pairs.
    pub headers: Vec<(String, String)>,
    /// The request body bytes.
    pub body: Vec<u8>,
    /// The identified LLM provider.
    pub provider: Provider,
    /// The Content-Length header value, if present.
    pub content_length: Option<u64>,
    /// Optional concrete upstream host (e.g. `us-central1-aiplatform.googleapis.com`
    /// or custom host). When `None`, defaults to `provider.hostname()`.
    pub upstream_host: Option<String>,
    /// Optional concrete upstream port. When `None`, defaults to 443 (https) or 80 (http).
    pub upstream_port: Option<u16>,
    /// Optional upstream scheme (`"https"` or `"http"`). Defaults to `"https"`.
    pub upstream_scheme: Option<String>,
    /// Optional budget provider override (used for `ProxyConfig.custom_hosts`).
    pub budget_provider_override: Option<BudgetProvider>,
    /// Optional logical provider name override (used for `ProxyConfig.custom_hosts`).
    pub provider_name_override: Option<String>,
    /// Optional explicit API dialect override (`"openai"`, `"openai_responses"`, `"anthropic"`, `"google"`).
    pub api_format_override: Option<String>,
}

/// A representation of an HTTP response from the handler.
pub struct ProxyResponse {
    /// The HTTP status code.
    pub status: u16,
    /// Response headers as (name, value) pairs (hop-by-hop and `content-length` stripped).
    pub headers: Vec<(String, String)>,
    /// The response body bytes.
    pub body: Vec<u8>,
}

/// Create a shared `reqwest::Client` with appropriate timeouts, compression support,
/// and disabled automatic redirects.
///
/// # Errors
///
/// Returns `ProxyError::Upstream` if the client cannot be built.
pub fn build_shared_client() -> Result<reqwest::Client, ProxyError> {
    build_shared_client_with_timeout(60)
}

/// Create a shared `reqwest::Client` with a configurable upstream request timeout
/// (`0` disables total request timeout while keeping the 5s connect timeout).
///
/// # Errors
///
/// Returns `ProxyError::Upstream` if the client cannot be built.
pub fn build_shared_client_with_timeout(timeout_secs: u64) -> Result<reqwest::Client, ProxyError> {
    upstream_client_builder(timeout_secs).build().map_err(|e| {
        tracing::debug!(error = %e, "failed to build HTTP client");
        ProxyError::Upstream("failed to build HTTP client".to_string())
    })
}

pub(crate) fn upstream_client_builder(timeout_secs: u64) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder()
        // Route directly to the addresses validated by Sanctum, including when
        // clients have exported HTTPS_PROXY to point at this listener.
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(10)
        // SECURITY: Disable automatic redirect following to prevent SSRF.
        .redirect(reqwest::redirect::Policy::none());

    if timeout_secs > 0 {
        builder = builder.timeout(Duration::from_secs(timeout_secs));
    }

    builder
}

fn offline_lease(path: &std::path::Path) -> Result<std::fs::File, ProxyError> {
    let file = BudgetTracker::open_owner_lock(path)?;
    file.try_lock_shared()
        .map_err(|e| ProxyError::BudgetBlocked {
            reason: format!("offline budget ledger unavailable: {e}"),
        })?;
    Ok(file)
}

/// Calculate the output reservation from the fields understood by this endpoint. When
/// budget enforcement is active, bind any default used for a generation request on the wire.
fn generation_reservation(request: &ProxyRequest, bind_default: bool) -> (u64, Option<Vec<u8>>) {
    let path = request.path.trim_end_matches('/');
    if path.ends_with("/embeddings") {
        return (0, None);
    }
    let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&request.body) else {
        return (DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS, None);
    };
    let Some(root) = json.as_object_mut() else {
        return (DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS, None);
    };
    let legacy_completions = path.ends_with("/completions") && !path.ends_with("/chat/completions");
    let candidates = ["n", "best_of"]
        .iter()
        .filter_map(|k| root.get(*k)?.as_u64())
        .max()
        .unwrap_or(1)
        .max(1);
    let prompt_count = if legacy_completions {
        root.get("prompt")
            .and_then(serde_json::Value::as_array)
            .filter(|p| {
                p.first()
                    .is_some_and(|first| first.is_string() || first.is_array())
            })
            .map_or(1, |p| p.len() as u64)
    } else {
        1
    };
    let (object, fields, count): (_, &[&str], _) =
        if path.ends_with(":generateContent") || path.ends_with(":streamGenerateContent") {
            let key = if root.contains_key("generation_config") {
                "generation_config"
            } else {
                "generationConfig"
            };
            let config = root.entry(key).or_insert_with(|| serde_json::json!({}));
            let Some(config) = config.as_object_mut() else {
                return (DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS, None);
            };
            let count = config
                .get("candidateCount")
                .or_else(|| config.get("candidate_count"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1)
                .max(1);
            (config, &["maxOutputTokens", "max_output_tokens"], count)
        } else if path.ends_with("/chat/completions") {
            let keys: &[&str] =
                if matches!(request.provider, Provider::OpenAi | Provider::AzureOpenAi) {
                    &["max_completion_tokens", "max_tokens"]
                } else {
                    &["max_tokens", "max_completion_tokens"]
                };
            (root, keys, candidates)
        } else if path.ends_with("/responses") {
            (root, &["max_output_tokens"], 1)
        } else if legacy_completions || path.ends_with("/messages") {
            (
                root,
                &["max_tokens"],
                candidates.saturating_mul(prompt_count),
            )
        } else {
            // Other APIs may price media, tools or stored context separately.
            return (DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS, None);
        };
    if let Some(cap) = fields
        .iter()
        .filter_map(|key| object.get(*key)?.as_u64())
        .max()
    {
        return (cap.saturating_mul(count), None);
    }
    let bound = DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS.saturating_mul(count);
    if bind_default {
        object.insert(
            fields[0].to_owned(),
            DEFAULT_UNSPECIFIED_MAX_OUTPUT_TOKENS.into(),
        );
        return (bound, Some(json.to_string().into_bytes()));
    }
    (bound, None)
}

/// Estimate inline text-token cost in cents. Provider-side context, non-token fees
/// and account-specific prices require reconciliation with the provider.
#[must_use]
pub fn estimate_request_pending_cents(
    request: &ProxyRequest,
    provider: BudgetProvider,
    model: Option<&str>,
    budget_config: &BudgetConfig,
) -> u64 {
    request_reservation(request, provider, model, budget_config, false).cents
}

struct RequestReservation {
    cents: u64,
    output_tokens: u64,
    capped_body: Option<Vec<u8>>,
}

fn request_reservation(
    request: &ProxyRequest,
    provider: BudgetProvider,
    model: Option<&str>,
    budget_config: &BudgetConfig,
    bind_default: bool,
) -> RequestReservation {
    if matches!(
        request.method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "DELETE"
    ) {
        return RequestReservation {
            cents: 0,
            output_tokens: 0,
            capped_body: None,
        };
    }
    let (output, body) = generation_reservation(request, bind_default);
    // One token per transmitted byte allows short-token text such as punctuation.
    let input = body.as_ref().map_or(request.body.len(), Vec::len) as u64;
    RequestReservation {
        cents: sanctum_budget::estimate_max_cost_cents(
            provider,
            model,
            input,
            output,
            Some(&budget_config.custom_pricing),
        ),
        output_tokens: output,
        capped_body: body,
    }
}

/// Resolve an explicit API usage format override from the request or budget config.
fn resolve_api_format<'a>(
    request: &'a ProxyRequest,
    budget_provider: BudgetProvider,
    budget_config: &'a BudgetConfig,
) -> Option<&'a str> {
    request
        .provider_name_override
        .as_deref()
        .and_then(|name| budget_config.providers.get(&name.to_ascii_lowercase()))
        .and_then(|p| p.api_format.as_deref())
        .or_else(|| {
            budget_config
                .providers
                .get(budget_provider.config_key())
                .and_then(|p| p.api_format.as_deref())
        })
        .or(request.api_format_override.as_deref())
}

/// Result of dispatching an HTTP request through the proxy handler.
pub enum HandledResponse {
    /// Complete buffered HTTP response (standard JSON, binary, or error).
    Buffered(ProxyResponse),
    /// Incremental real-time SSE streaming response (zero-wait TTFT).
    Streaming(Box<StreamingProxyResponse>),
}

/// An active upstream SSE response ready to be streamed chunk-by-chunk with
/// overlap-aware credential redaction and live budget accounting.
pub struct StreamingProxyResponse {
    /// Upstream HTTP status code.
    pub status: u16,
    /// Redacted upstream response headers (`content-length` & hop-by-hop stripped).
    pub headers: Vec<(String, String)>,
    upstream_response: reqwest::Response,
    state: HandlerState,
    budget_provider: BudgetProvider,
    record_usage: bool,
    api_format: Option<String>,
    charge_estimate: StreamChargeEstimate,
    cost_guard: PendingCostGuard,
    offline_owner: Option<std::fs::File>,
    max_body: u64,
}

impl StreamingProxyResponse {
    /// Stream redacted SSE frames incrementally to `writer` using HTTP/1.1
    /// `Transfer-Encoding: chunked`, flushing immediately as safe tokens arrive.
    ///
    /// Records observed token usage (even on mid-stream client disconnect or
    /// upstream error) and releases the in-flight `PendingCostGuard` cleanly.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError` if upstream reading, size limiting, or downstream
    /// writing fails.
    pub async fn stream_to<W>(mut self, writer: &mut W, keep_alive: bool) -> Result<(), ProxyError>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        let write_timeout = Duration::from_secs(self.state.proxy_config.idle_timeout_secs.max(1));
        let header_bytes =
            crate::connect::format_chunked_response_headers(self.status, &self.headers, keep_alive);
        // The provider has already accepted the request even if the client left
        // before receiving the HTTP headers. Route that failure through settlement.
        let mut stream_err = write_stream_bytes(writer, &[&header_bytes], write_timeout)
            .await
            .err();

        let mut processor = crate::sse::SseStreamingProcessor::new();
        let mut total_bytes: u64 = 0;
        let mut upstream_eof = false;

        while stream_err.is_none() {
            match self.upstream_response.chunk().await {
                Ok(Some(chunk)) => {
                    total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                    if total_bytes > self.max_body {
                        stream_err = Some(ProxyError::PayloadTooLarge {
                            reason: format!(
                                "streaming response body exceeded maximum limit ({} bytes)",
                                self.max_body
                            ),
                        });
                        break;
                    }
                    let ready = match processor.push_bytes(&chunk) {
                        Ok(ready) => ready,
                        Err(e) => {
                            stream_err = Some(e);
                            break;
                        }
                    };
                    if !ready.is_empty() {
                        if let Err(e) = write_http_chunk(writer, &ready, write_timeout).await {
                            stream_err = Some(e);
                            break;
                        }
                    }
                }
                Ok(None) => {
                    upstream_eof = true;
                    break;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "upstream streaming chunk failed");
                    stream_err = Some(ProxyError::Upstream(
                        "failed to read upstream response stream".to_owned(),
                    ));
                    break;
                }
            }
        }

        if stream_err.is_none() {
            match processor.finish() {
                Ok(tail) if !tail.is_empty() => {
                    if let Err(e) = write_http_chunk(writer, &tail, write_timeout).await {
                        stream_err = Some(e);
                    }
                }
                Ok(_) => {}
                Err(e) => stream_err = Some(e),
            }
        }
        let total_redactions = processor.total_redactions();
        if total_redactions > 0 {
            tracing::warn!(
                count = total_redactions,
                "redacted credentials from streaming SSE response"
            );
        }
        let usage = self
            .record_usage
            .then(|| {
                self.charge_estimate.reconcile(
                    self.status,
                    self.budget_provider,
                    &processor,
                    self.api_format.as_deref(),
                    upstream_eof,
                )
            })
            .flatten();
        if let Some(usage) = usage {
            if let Err(e) =
                record_and_persist_usage(&self.state, usage, &mut self.offline_owner).await
            {
                tracing::warn!(error = %e, "failed to persist streaming usage after headers sent");
                stream_err.get_or_insert(e);
            }
        }

        drop(self.offline_owner);
        self.cost_guard.defuse();

        if let Some(err) = stream_err {
            return Err(err);
        }
        write_stream_bytes(writer, &[b"0\r\n\r\n"], write_timeout).await
    }
}

async fn record_and_persist_usage(
    state: &HandlerState,
    usage: TokenUsage,
    offline_owner: &mut Option<std::fs::File>,
) -> Result<(), ProxyError> {
    let recorded = {
        let mut tracker = state
            .budget_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.maybe_reset_daily();
        let recorded = crate::usage::record_detailed_usage(&mut tracker, usage);
        drop(tracker);
        recorded
    };
    persist_recorded_usage(state, &recorded, offline_owner).await
}

async fn write_http_chunk<W>(
    writer: &mut W,
    payload: &[u8],
    limit: Duration,
) -> Result<(), ProxyError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let size_line = format!("{:x}\r\n", payload.len());
    write_stream_bytes(writer, &[size_line.as_bytes(), payload, b"\r\n"], limit).await
}

async fn write_stream_bytes<W>(
    writer: &mut W,
    buffers: &[&[u8]],
    limit: Duration,
) -> Result<(), ProxyError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    tokio::time::timeout(limit, async {
        for buffer in buffers {
            writer.write_all(buffer).await?;
        }
        writer.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "SSE client write timed out")
    })??;
    Ok(())
}

async fn persist_recorded_usage(
    state: &HandlerState,
    usage: &TokenUsage,
    offline_owner: &mut Option<std::fs::File>,
) -> Result<(), ProxyError> {
    if state.daemon_sync.is_none() && state.state_file.is_none() {
        return Ok(());
    }
    let usage_id = sanctum_types::auth::generate_token()?;
    let mut synced = false;
    if let Some(sync) = &state.daemon_sync {
        if offline_owner.is_none() {
            synced = sync.record_usage_with_id(usage, Some(&usage_id)).await;
        }
    }
    if !synced {
        if let Some(path) = &state.state_file {
            if offline_owner.is_none() {
                *offline_owner = Some(offline_lease(path)?);
            }
            let mut local = state
                .budget_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *local = BudgetTracker::record_to_file(path, &state.budget_config, usage, &usage_id)
                .map_err(|e| ProxyError::BudgetBlocked {
                    reason: format!("cannot persist budget usage: {e}"),
                })?;
        } else {
            return Err(ProxyError::BudgetBlocked {
                reason: "daemon failed to acknowledge budget usage".to_owned(),
            });
        }
    }
    Ok(())
}

/// Handle a single proxied request end-to-end, buffering the full response body.
///
/// Streaming connection handlers should prefer [`handle_request_stream`] to avoid
/// delaying Time-To-First-Token on SSE responses.
///
/// # Errors
///
/// Returns `ProxyError` for any validation, policy, or upstream failure.
pub async fn handle_request(
    state: &HandlerState,
    request: ProxyRequest,
) -> Result<ProxyResponse, ProxyError> {
    let prepared = prepare_upstream(state, request).await?;
    finish_buffered_response(state, prepared).await
}

/// Handle a single proxied request, returning [`HandledResponse::Streaming`] for
/// `text/event-stream` responses so tokens stream incrementally to clients.
///
/// # Errors
///
/// Returns `ProxyError` for any validation, policy, or upstream failure.
pub async fn handle_request_stream(
    state: &HandlerState,
    request: ProxyRequest,
) -> Result<HandledResponse, ProxyError> {
    let prepared = prepare_upstream(state, request).await?;
    if prepared.is_sse_response
        && !is_binary_payload(
            prepared.raw_content_type.as_deref(),
            prepared.raw_content_encoding.as_deref(),
        )
    {
        return Ok(HandledResponse::Streaming(Box::new(
            StreamingProxyResponse {
                status: prepared.status,
                headers: prepared.response_headers,
                upstream_response: prepared.upstream_response,
                state: state.clone(),
                budget_provider: prepared.budget_provider,
                record_usage: prepared.record_usage,
                api_format: prepared.api_format,
                charge_estimate: prepared.charge_estimate,
                cost_guard: prepared.cost_guard,
                offline_owner: prepared.offline_owner,
                max_body: prepared.max_body,
            },
        )));
    }
    let buffered = finish_buffered_response(state, prepared).await?;
    Ok(HandledResponse::Buffered(buffered))
}

/// Fallback for a successful streaming request whose final usage is unavailable.
/// A blocking budget charges the full reserved output allowance on an ambiguous
/// completion. The provider may have generated more than the proxy received.
struct StreamChargeEstimate {
    request_model: Option<String>,
    input_bytes: u64,
    reserved_output_tokens: Option<u64>,
}

impl StreamChargeEstimate {
    fn reconcile(
        &self,
        status: u16,
        provider: BudgetProvider,
        processor: &crate::sse::SseStreamingProcessor,
        dialect: Option<&str>,
        upstream_eof: bool,
    ) -> Option<TokenUsage> {
        use crate::sse::StreamUsageReport;
        let report = processor.usage_report(dialect, upstream_eof);
        if !(200..300).contains(&status) {
            // Only an explicit usage report can charge an unsuccessful request.
            return report.map(|r| r.usage.for_provider(provider));
        }
        let StreamUsageReport {
            mut usage,
            reported_input,
            final_output,
        } = report.unwrap_or_else(|| StreamUsageReport {
            usage: TokenUsage {
                provider,
                model: "unknown".to_owned(),
                input_tokens: 0,
                output_tokens: 0,
                cache_creation_tokens: 0,
                cache_creation_1h_tokens: 0,
                cache_read_tokens: 0,
                thinking_tokens: 0,
            },
            reported_input: false,
            final_output: false,
        });
        if !reported_input {
            // For Anthropic, cache reads and writes are separate billable input
            // buckets. Estimate only the part of the inline request still unaccounted for.
            usage.input_tokens = self
                .input_bytes
                .saturating_sub(usage.cache_read_tokens)
                .saturating_sub(usage.cache_creation_tokens)
                .saturating_sub(usage.cache_creation_1h_tokens);
        }
        if usage.model == "unknown" {
            if let Some(model) = &self.request_model {
                usage.model.clone_from(model);
            }
        }
        if !final_output {
            // One token per observed byte is conservative for inline text. With
            // a blocking cap we use the admitted output allowance instead.
            let estimated = self
                .reserved_output_tokens
                .unwrap_or_else(|| processor.observed_delta_bytes());
            let visible = if usage.provider == BudgetProvider::Google {
                estimated.saturating_sub(usage.thinking_tokens)
            } else {
                estimated
            };
            usage.output_tokens = usage.output_tokens.max(visible);
        }
        if !reported_input || !final_output {
            tracing::warn!(
                provider = ?provider,
                model = %usage.model,
                estimated_input_tokens = usage.input_tokens,
                estimated_output_tokens = usage.output_tokens,
                estimated_input = !reported_input,
                estimated_output = !final_output,
                reserved_output = self.reserved_output_tokens.is_some(),
                "stream ended without final usage; recording estimated spend"
            );
        }
        Some(usage.for_provider(provider))
    }
}

struct PreparedUpstream {
    status: u16,
    response_headers: Vec<(String, String)>,
    raw_content_type: Option<String>,
    raw_content_encoding: Option<String>,
    is_sse_response: bool,
    is_streaming_request: bool,
    upstream_response: reqwest::Response,
    cost_guard: PendingCostGuard,
    offline_owner: Option<std::fs::File>,
    budget_provider: BudgetProvider,
    record_usage: bool,
    api_format: Option<String>,
    charge_estimate: StreamChargeEstimate,
    max_body: u64,
}

#[allow(clippy::too_many_lines)]
async fn prepare_upstream(
    state: &HandlerState,
    mut request: ProxyRequest,
) -> Result<PreparedUpstream, ProxyError> {
    let max_body = state.proxy_config.max_response_body_bytes as u64;

    // 1. Check request body size limit.
    check_request_body_size(&request, max_body)?;

    // 2. Validate and resolve the upstream URL.
    let upstream_url = match request.upstream_host.as_deref() {
        Some(host) => {
            let scheme = request.upstream_scheme.as_deref().unwrap_or("https");
            resolve_upstream_for_host(
                scheme,
                host,
                request.upstream_port,
                &request.path,
                request.query.as_deref(),
            )?
        }
        None => resolve_upstream(&request.provider, &request.path, request.query.as_deref())?,
    };

    let budget_provider = request
        .budget_provider_override
        .unwrap_or_else(|| request.provider.to_budget_provider());
    let provider_name = request
        .provider_name_override
        .as_deref()
        .unwrap_or_else(|| request.provider.display_name());

    // 3. Model allowlist enforcement (supports JSON `"model"` AND Gemini/Vertex/Azure/Bedrock URL paths).
    let extracted_model = extract_request_model(&request);
    if state.proxy_config.enforce_allowed_models {
        check_model_allowlist(
            &request,
            budget_provider,
            provider_name,
            extracted_model.as_deref(),
            &state.budget_config,
        )?;
    }

    // 4. Budget TOCTOU mitigation: reserve request-aware upper-bound pending cost for THIS provider.
    request.body = state.egress_policy.prepare_request(&request)?;
    let is_streaming_request = request_body_has_stream_flag(&request.body);
    request.body =
        maybe_inject_openai_stream_options(request.provider, &request.path, request.body);
    let reservation = request_reservation(
        &request,
        budget_provider,
        extracted_model.as_deref(),
        &state.budget_config,
        state.proxy_config.enforce_budget,
    );
    let mut bind_default = false;
    state.claim_reservation_book()?;
    let provider_counter = state.provider_pending_counter(budget_provider);
    let cost_guard = PendingCostGuard::new(
        Arc::clone(&provider_counter),
        Some(Arc::clone(&state.pending_cost)),
        reservation.cents,
    )?;

    let mut offline_owner = None;
    let mut budget_warning_header: Option<String> = None;
    // 5. Enforce budget (prefer shared daemon IPC when configured & online; fall back to local tracker).
    if state.proxy_config.enforce_budget {
        let pending_for_provider = provider_counter.load(Ordering::SeqCst);
        let total_pending = state.pending_cost.load(Ordering::SeqCst);
        let daemon_verdict = if let Some(ref sync) = state.daemon_sync {
            sync.check_budget_with_pending(
                budget_provider.config_key(),
                // An empty model identifies a write whose model could not be resolved.
                extracted_model
                    .as_deref()
                    .or_else(|| request.method.eq_ignore_ascii_case("POST").then_some("")),
                pending_for_provider,
                total_pending,
            )
            .await
        } else {
            None
        };

        if daemon_verdict.is_none() && state.egress_policy.require_daemon() {
            return Err(ProxyError::PolicyBlocked {
                reason: "daemon budget check unavailable".to_owned(),
            });
        }

        bind_default = daemon_verdict.as_ref().is_some_and(|(_, binding)| *binding);
        if let Some((EnforcementResult::Blocked { ref message }, _)) = daemon_verdict {
            // The daemon has already applied its own action_on_limit and model policy.
            return Err(ProxyError::BudgetBlocked {
                reason: message.clone(),
            });
        } else if let Some((EnforcementResult::Warning { ref message, .. }, _)) = daemon_verdict {
            tracing::warn!(%message, "budget threshold reached (daemon)");
            budget_warning_header = Some(message.clone());
        }

        // A shared daemon can enforce a broader budget than this repository.
        // Both policies must admit the request against the latest recorded spend.
        let mut tracker = state
            .budget_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = &state.state_file {
            if daemon_verdict.is_none() {
                offline_owner = Some(offline_lease(path)?);
            }
            *tracker = BudgetTracker::load_or_new(path, &state.budget_config).map_err(|e| {
                ProxyError::BudgetBlocked {
                    reason: format!("failed to read budget ledger: {e}"),
                }
            })?;
        }
        tracker.maybe_reset_daily();
        bind_default |= state.budget_config.action_on_limit
            == sanctum_types::config::PolicyAction::Block
            && tracker.has_limit(budget_provider);
        let verdict = check_budget_with_pending(
            &tracker,
            budget_provider,
            pending_for_provider,
            total_pending,
        );
        drop(tracker);
        match verdict {
            EnforcementResult::Blocked { message } => match state.budget_config.action_on_limit {
                sanctum_types::config::PolicyAction::Warn => {
                    tracing::warn!(%message, "budget limit exceeded (action_on_limit = warn)");
                    budget_warning_header = Some(message);
                }
                sanctum_types::config::PolicyAction::Log => {
                    tracing::info!(%message, "budget limit exceeded (action_on_limit = log)");
                }
                _ => return Err(ProxyError::BudgetBlocked { reason: message }),
            },
            EnforcementResult::Warning { message, .. } => {
                tracing::warn!(%message, "budget threshold reached");
                if budget_warning_header.is_none() {
                    budget_warning_header = Some(message);
                }
            }
            EnforcementResult::Allowed => {}
        }
    }

    if bind_default {
        if let Some(body) = reservation.capped_body {
            request.body = body;
        }
    }
    let outbound_body = std::mem::take(&mut request.body);
    let request_input_bytes = outbound_body.len() as u64;

    // 7. Send the upstream request. On error, `cost_guard` drops and releases automatically.
    let upstream_response = send_upstream(state, &request, &upstream_url, outbound_body).await?;

    let status = upstream_response.status().as_u16();

    // 8. Collect response headers: strip hop-by-hop AND `content-length` (so we never emit
    //    duplicate Content-Length headers after redaction/decompression).
    let mut raw_content_encoding: Option<String> = None;
    let mut raw_content_type: Option<String> = None;
    let mut response_headers: Vec<(String, String)> = upstream_response
        .headers()
        .iter()
        .filter(|(name, _)| {
            let n = name.as_str();
            is_forwardable_response_header(n) && !n.eq_ignore_ascii_case("content-length")
        })
        .filter_map(|(name, value)| {
            value.to_str().ok().map(|v| {
                if name.as_str().eq_ignore_ascii_case("content-encoding") {
                    raw_content_encoding = Some(v.to_owned());
                }
                if name.as_str().eq_ignore_ascii_case("content-type") {
                    raw_content_type = Some(v.to_owned());
                }
                let (redacted_value, events) = redact_credentials(v);
                if !events.is_empty() {
                    tracing::warn!(
                        header = %name,
                        count = events.len(),
                        "redacted credentials from response header"
                    );
                }
                (name.to_string(), redacted_value)
            })
        })
        .collect();
    if let Some(warning) = budget_warning_header {
        let sanitized = warning.replace(['\r', '\n'], " ");
        response_headers.push(("x-sanctum-budget-warning".to_owned(), sanitized));
    }

    let is_sse_response = request.method != "HEAD"
        && !matches!(status, 204 | 304)
        && raw_content_type.as_deref().is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
        });
    if is_sse_response
        && is_binary_payload(raw_content_type.as_deref(), raw_content_encoding.as_deref())
    {
        return Err(ProxyError::Upstream(
            "unsupported content encoding for SSE response".to_owned(),
        ));
    }
    let api_format =
        resolve_api_format(&request, budget_provider, &state.budget_config).map(str::to_owned);

    Ok(PreparedUpstream {
        status,
        response_headers,
        raw_content_type,
        raw_content_encoding,
        is_sse_response,
        is_streaming_request,
        upstream_response,
        cost_guard,
        offline_owner,
        budget_provider,
        record_usage: !matches!(
            request.method.as_str(),
            "GET" | "HEAD" | "OPTIONS" | "DELETE"
        ),
        api_format,
        charge_estimate: StreamChargeEstimate {
            request_model: extracted_model,
            input_bytes: request_input_bytes,
            reserved_output_tokens: bind_default.then_some(reservation.output_tokens),
        },
        max_body,
    })
}

async fn finish_buffered_response(
    state: &HandlerState,
    mut prepared: PreparedUpstream,
) -> Result<ProxyResponse, ProxyError> {
    // 9. Read response body with size limit (reqwest transparently decompresses gzip/br/deflate).
    let response = read_response_body_limited(prepared.upstream_response, prepared.max_body).await;
    if prepared.is_sse_response {
        let mut processor = crate::sse::SseStreamingProcessor::new();
        let body = response.and_then(|body| redact_sse_response_body(&body, &mut processor));
        if prepared.record_usage {
            if let Some(usage) = prepared.charge_estimate.reconcile(
                prepared.status,
                prepared.budget_provider,
                &processor,
                prepared.api_format.as_deref(),
                body.is_ok(),
            ) {
                record_and_persist_usage(state, usage, &mut prepared.offline_owner).await?;
            }
        }
        return Ok(ProxyResponse {
            status: prepared.status,
            headers: prepared.response_headers,
            body: body?,
        });
    }
    let response_body = response?;

    // 10. Extract and record usage BEFORE releasing `cost_guard` (zero TOCTOU window!).
    let recorded_usage = if !prepared.record_usage
        || is_binary_payload(
            prepared.raw_content_type.as_deref(),
            prepared.raw_content_encoding.as_deref(),
        ) {
        None
    } else if let Ok(body_str) = std::str::from_utf8(&response_body) {
        let mut tracker = state
            .budget_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.maybe_reset_daily();

        let extracted = if prepared.is_streaming_request {
            crate::usage::record_sse_token_usage_with_format_if_available(
                &mut tracker,
                body_str,
                Some(prepared.budget_provider),
                prepared.api_format.as_deref(),
            )
            .or_else(|| {
                tracing::debug!("SSE usage extraction found no usage data; trying JSON fallback");
                crate::usage::record_token_usage_with_format_if_available(
                    &mut tracker,
                    body_str,
                    Some(prepared.budget_provider),
                    prepared.api_format.as_deref(),
                )
            })
        } else {
            crate::usage::record_token_usage_with_format_if_available(
                &mut tracker,
                body_str,
                Some(prepared.budget_provider),
                prepared.api_format.as_deref(),
            )
        };
        drop(tracker);
        extracted
    } else {
        None
    };

    if let Some(ref usage) = recorded_usage {
        persist_recorded_usage(state, usage, &mut prepared.offline_owner).await?;
    }
    drop(prepared.offline_owner);
    prepared.cost_guard.defuse();

    // 11. Redact credentials from response body (overlap-aware for SSE, binary-safe otherwise).
    let final_body = redact_response_body_aware(
        response_body,
        prepared.raw_content_type.as_deref(),
        prepared.raw_content_encoding.as_deref(),
    );

    Ok(ProxyResponse {
        status: prepared.status,
        headers: prepared.response_headers,
        body: final_body,
    })
}

/// Determine whether a payload should be treated as opaque binary (never mangled with `from_utf8_lossy`).
pub(crate) fn is_binary_payload(
    content_type: Option<&str>,
    content_encoding: Option<&str>,
) -> bool {
    if let Some(enc) = content_encoding {
        let enc_lower = enc.trim().to_ascii_lowercase();
        if !enc_lower.is_empty() && enc_lower != "identity" {
            return true;
        }
    }
    if let Some(ct) = content_type {
        let ct_lower = ct.trim().to_ascii_lowercase();
        if BINARY_CONTENT_TYPE_PREFIXES
            .iter()
            .any(|prefix| ct_lower.starts_with(prefix))
        {
            return true;
        }
    }
    false
}

/// Redact credentials from SSE streaming response body using sliding-window / delta reassembly.
fn redact_sse_response_body(
    response_body: &[u8],
    processor: &mut crate::sse::SseStreamingProcessor,
) -> Result<Vec<u8>, ProxyError> {
    let body = std::str::from_utf8(response_body)
        .map_err(|_| ProxyError::Upstream("invalid UTF-8 in SSE response".into()))?;
    let (redacted, count) = crate::sse::redact_sse_stream(body, processor)?;
    if count > 0 {
        tracing::warn!(count, "redacted credentials from SSE response stream");
    }
    Ok(redacted.into_bytes())
}

/// Redact credentials from response body bytes, preserving binary/encoded bodies untouched.
fn redact_response_body_aware(
    response_body: Vec<u8>,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
) -> Vec<u8> {
    if response_body.is_empty() || is_binary_payload(content_type, content_encoding) {
        return response_body;
    }
    redact_response_body(response_body)
}

/// Redact credentials from response body bytes.
///
/// Preserves raw non-UTF-8 bytes when no credentials are detected, while still
/// catching adversarial invalid-UTF-8-plus-secret smuggling payloads.
fn redact_response_body(response_body: Vec<u8>) -> Vec<u8> {
    if response_body.is_empty() {
        return response_body;
    }
    if let Ok(body_str) = std::str::from_utf8(&response_body) {
        let (redacted, events) = redact_credentials(body_str);
        if !events.is_empty() {
            tracing::warn!(
                count = events.len(),
                "redacted credentials from response body"
            );
            return redacted.into_bytes();
        }
        return response_body;
    }

    let lossy = String::from_utf8_lossy(&response_body);
    let (redacted, events) = redact_credentials(&lossy);
    if events.is_empty() {
        response_body
    } else {
        tracing::warn!(
            count = events.len(),
            "redacted credentials from non-UTF-8 response body"
        );
        redacted.into_bytes()
    }
}

/// Inject `stream_options: {"include_usage": true}` on `OpenAI`-compatible streaming
/// `/chat/completions` JSON requests when absent so streaming responses report usage.
#[must_use]
pub fn maybe_inject_openai_stream_options(
    provider: Provider,
    path: &str,
    body: Vec<u8>,
) -> Vec<u8> {
    let is_openai_chat_provider = matches!(
        provider,
        Provider::OpenAi
            | Provider::AzureOpenAi
            | Provider::OpenRouter
            | Provider::Groq
            | Provider::XAi
            | Provider::DeepSeek
            | Provider::Mistral
            | Provider::Custom
    );
    if !is_openai_chat_provider || body.is_empty() || !path.contains("/chat/completions") {
        return body;
    }

    let Ok(body_str) = std::str::from_utf8(&body) else {
        return body;
    };
    let Ok(mut json) = serde_json::from_str::<serde_json::Value>(body_str) else {
        return body;
    };
    let Some(obj) = json.as_object_mut() else {
        return body;
    };

    if obj.get("stream").and_then(serde_json::Value::as_bool) != Some(true) {
        return body;
    }

    let modified = match obj.get_mut("stream_options") {
        None | Some(serde_json::Value::Null) => {
            obj.insert(
                "stream_options".to_owned(),
                serde_json::json!({ "include_usage": true }),
            );
            true
        }
        Some(serde_json::Value::Object(opts))
            if opts
                .get("include_usage")
                .and_then(serde_json::Value::as_bool)
                != Some(true) =>
        {
            opts.insert("include_usage".to_owned(), serde_json::Value::Bool(true));
            true
        }
        _ => false,
    };

    if modified {
        serde_json::to_vec(&json).unwrap_or(body)
    } else {
        body
    }
}

/// Build and send the upstream HTTP request.
///
/// Strips `host`, `content-length`, `accept-encoding` (so `reqwest` manages
/// transparent gzip/brotli/deflate decompression cleanly), and hop-by-hop headers.
async fn send_upstream(
    state: &HandlerState,
    request: &ProxyRequest,
    upstream_url: &str,
    request_body: Vec<u8>,
) -> Result<reqwest::Response, ProxyError> {
    let mut req_builder = match request.method.as_str() {
        "GET" => state.client.get(upstream_url),
        "POST" => state.client.post(upstream_url),
        "PUT" => state.client.put(upstream_url),
        "DELETE" => state.client.delete(upstream_url),
        "PATCH" => state.client.patch(upstream_url),
        "HEAD" => state.client.head(upstream_url),
        other => {
            return Err(ProxyError::MethodNotAllowed {
                method: other.to_owned(),
            });
        }
    };

    // Forward headers, stripping hop-by-hop, host, content-length, and accept-encoding
    // (reqwest automatically sets Accept-Encoding and decompresses gzip/br/deflate
    // ONLY when Accept-Encoding is not manually overridden).
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if lower != "host"
            && lower != "content-length"
            && lower != "accept-encoding"
            && is_forwardable_response_header(&lower)
        {
            req_builder = req_builder.header(name.as_str(), value.as_str());
        }
    }

    if !request_body.is_empty() {
        req_builder = req_builder.body(request_body);
    }

    req_builder.send().await.map_err(|e| {
        tracing::debug!(error = %e, "upstream request failed");
        ProxyError::Upstream("upstream request failed".to_string())
    })
}

/// Check whether a request body contains `"stream": true`.
fn request_body_has_stream_flag(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let Ok(body_str) = std::str::from_utf8(body) else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body_str) else {
        return false;
    };
    json.get("stream").and_then(serde_json::Value::as_bool) == Some(true)
}

/// Check the request body size against the configured limit.
fn check_request_body_size(request: &ProxyRequest, max_bytes: u64) -> Result<(), ProxyError> {
    if let Some(content_length) = request.content_length {
        if content_length > max_bytes {
            return Err(ProxyError::PayloadTooLarge {
                reason: format!(
                    "request body ({content_length} bytes) exceeds limit ({max_bytes} bytes)"
                ),
            });
        }
    }

    let body_len = request.body.len() as u64;
    if body_len > max_bytes {
        return Err(ProxyError::PayloadTooLarge {
            reason: format!("request body ({body_len} bytes) exceeds limit ({max_bytes} bytes)"),
        });
    }

    Ok(())
}

/// Read the response body from upstream with a streaming size limit.
async fn read_response_body_limited(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, ProxyError> {
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes {
            return Err(ProxyError::PayloadTooLarge {
                reason: format!(
                    "response body ({content_length} bytes) exceeds limit ({max_bytes} bytes)"
                ),
            });
        }
    }

    let mut total: u64 = 0;
    let mut chunks: Vec<bytes::Bytes> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        tracing::debug!(error = %e, "failed to read response body");
        ProxyError::Upstream("failed to read response body".to_string())
    })? {
        total = total.saturating_add(chunk.len() as u64);
        if total > max_bytes {
            return Err(ProxyError::PayloadTooLarge {
                reason: format!("response body ({total} bytes) exceeds limit ({max_bytes} bytes)"),
            });
        }
        chunks.push(chunk);
    }

    let capacity = usize::try_from(total).unwrap_or(usize::MAX);
    let mut body = Vec::with_capacity(capacity);
    for chunk in chunks {
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Extract the requested model identifier from the JSON body or URL path.
///
/// Uses the model selected by the URL when present, otherwise the JSON `"model"` field. Supports
/// (Google Gemini `/models/<model>:...`, Vertex AI `/publishers/google/models/<model>:...`,
/// Azure `/deployments/<model>/...`, AWS Bedrock `/model/<model>/...`).
#[must_use]
pub fn extract_request_model(request: &ProxyRequest) -> Option<String> {
    // In path-addressed APIs the URL selects the deployment, even if a body
    // also carries model metadata.
    if let Some(model) = extract_model_from_path(&request.path) {
        return Some(model);
    }
    if !request.body.is_empty() {
        if let Ok(body_str) = std::str::from_utf8(&request.body) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(body_str) {
                if let Some(model) = json.get("model").and_then(serde_json::Value::as_str) {
                    if !model.is_empty() {
                        return Some(model.to_owned());
                    }
                }
            }
        }
    }

    None
}

/// Extract a model name from provider URL path conventions.
#[must_use]
pub fn extract_model_from_path(path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    for (idx, seg) in segments.iter().enumerate() {
        // Google Gemini & Vertex AI: `.../models/<model>:generateContent` or `.../models/<model>`
        if *seg == "models" {
            if let Some(next) = segments.get(idx + 1) {
                let model = next.split(':').next().unwrap_or(next);
                if !model.is_empty() {
                    return Some(model.to_owned());
                }
            }
        }
        // Azure OpenAI: `/openai/deployments/<deployment>/chat/completions`
        if *seg == "deployments" {
            if let Some(next) = segments.get(idx + 1) {
                if !next.is_empty() {
                    return Some((*next).to_owned());
                }
            }
        }
        // AWS Bedrock: `/model/<model_id>/invoke` or `/model/<model_id>/converse`
        if *seg == "model" {
            if let Some(next) = segments.get(idx + 1) {
                if !next.is_empty() {
                    return Some((*next).to_owned());
                }
            }
        }
    }

    None
}

/// Check the model allowlist for the given request.
fn check_model_allowlist(
    request: &ProxyRequest,
    budget_provider: BudgetProvider,
    provider_name: &str,
    model: Option<&str>,
    budget_config: &BudgetConfig,
) -> Result<(), ProxyError> {
    let Some(model) = model else {
        let restricted = [
            budget_provider.config_key(),
            &provider_name.to_ascii_lowercase(),
        ]
        .iter()
        .any(|key| {
            budget_config
                .providers
                .get(*key)
                .is_some_and(|cfg| cfg.allowed_models.is_some())
        });
        if restricted && !matches!(request.method.as_str(), "GET" | "HEAD") {
            return Err(ProxyError::ModelNotAllowed {
                model: "<unidentified>".to_owned(),
                provider: provider_name.to_owned(),
            });
        }
        return Ok(());
    };

    let allowed = is_model_allowed(&budget_provider, model, budget_config)
        && is_model_allowed_for_name(provider_name, model, budget_config);

    if !allowed {
        return Err(ProxyError::ModelNotAllowed {
            model: model.to_owned(),
            provider: provider_name.to_owned(),
        });
    }

    Ok(())
}

/// Create an error response with the given status and message.
#[must_use]
pub fn error_response(error: &ProxyError) -> ProxyResponse {
    let status = error.status_code();
    let body = serde_json::json!({
        "error": {
            "type": error_type_str(error),
            "message": error.to_string(),
        }
    });
    let body_str = serde_json::to_string(&body)
        .unwrap_or_else(|_| r#"{"error":{"message":"internal error"}}"#.to_owned());
    ProxyResponse {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body_str.into_bytes(),
    }
}

/// Map an error variant to a stable type string for the JSON response.
const fn error_type_str(error: &ProxyError) -> &'static str {
    match error {
        ProxyError::PayloadTooLarge { .. } => "payload_too_large",
        ProxyError::BudgetBlocked { .. } => "budget_exceeded",
        ProxyError::PolicyBlocked { .. } => "policy_blocked",
        ProxyError::ModelNotAllowed { .. } => "model_not_allowed",
        ProxyError::InvalidPath { .. } => "invalid_path",
        ProxyError::SsrfBlocked { .. } => "ssrf_blocked",
        ProxyError::MethodNotAllowed { .. } => "method_not_allowed",
        ProxyError::ConflictingContentLength => "conflicting_content_length",
        ProxyError::DnsResolutionFailed { .. } | ProxyError::ConnectFailed { .. } => {
            "connect_error"
        }
        ProxyError::Upstream(_) | ProxyError::TunnelTimeout { .. } => "upstream_error",
        _ => "internal_error",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sanctum_types::config::ProviderBudgetConfig;
    use std::collections::HashMap;

    fn make_req(provider: Provider, method: &str, path: &str, body: Vec<u8>) -> ProxyRequest {
        ProxyRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            query: None,
            headers: vec![],
            content_length: if body.is_empty() {
                None
            } else {
                Some(body.len() as u64)
            },
            body,
            provider,
            upstream_host: None,
            upstream_port: None,
            upstream_scheme: None,
            budget_provider_override: None,
            provider_name_override: None,
            api_format_override: None,
        }
    }

    #[tokio::test]
    async fn client_disconnect_settles_observed_usage_and_releases_reservation() {
        use tokio::io::AsyncReadExt;
        let config = BudgetConfig::default();
        let provider = BudgetProvider::Anthropic;
        let state = HandlerState::new(
            reqwest::Client::new(),
            BudgetTracker::new(&config),
            config,
            ProxyConfig::default(),
        );
        let headers = vec![("content-type".to_owned(), "text/event-stream".to_owned())];
        // Capacity ends exactly after the headers. Dropping the reader deterministically
        // fails the next write, after the usage event has been observed.
        let capacity = crate::connect::format_chunked_response_headers(200, &headers, false).len();
        let (mut writer, mut reader) = tokio::io::duplex(capacity);
        let usage = "event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":1000000}}}\n\n";
        let upstream_response = hyper::Response::new(usage).into();
        let response = StreamingProxyResponse {
            status: 200,
            headers,
            upstream_response,
            state: state.clone(),
            budget_provider: provider,
            record_usage: true,
            api_format: Some("anthropic".to_owned()),
            charge_estimate: StreamChargeEstimate {
                request_model: Some("claude-sonnet-4-6".to_owned()),
                input_bytes: 0,
                reserved_output_tokens: None,
            },
            cost_guard: PendingCostGuard::new(
                state.provider_pending_counter(provider),
                Some(state.pending_cost.clone()),
                100,
            )
            .unwrap(),
            offline_owner: None,
            max_body: DEFAULT_MAX_BODY_BYTES,
        };
        let task = tokio::spawn(async move { response.stream_to(&mut writer, false).await });
        let mut data = vec![0u8; capacity];
        reader.read_exact(&mut data).await.unwrap();
        drop(reader);
        assert!(task.await.unwrap().is_err());
        assert_eq!(state.pending_cost_for(provider), 0);
        assert_eq!(
            state
                .budget_tracker
                .lock()
                .unwrap()
                .status(provider)
                .session_spent_cents,
            300
        );
    }

    #[tokio::test]
    async fn cancelled_openai_stream_without_usage_frame_reconciles_conservative_spend() {
        use tokio::io::AsyncReadExt;
        let config = BudgetConfig::default();
        let provider = BudgetProvider::OpenAI;
        let state = HandlerState::new(
            reqwest::Client::new(),
            BudgetTracker::new(&config),
            config,
            ProxyConfig::default(),
        );
        let headers = vec![("content-type".to_owned(), "text/event-stream".to_owned())];
        let capacity = crate::connect::format_chunked_response_headers(200, &headers, false).len();
        let (mut writer, mut reader) = tokio::io::duplex(capacity);
        // The proxy has received a large delta but no provider usage report.
        let big_text = "x".repeat(40_000);
        let delta_frame = format!(
            "data: {{\"id\":\"chatcmpl-1\",\"choices\":[{{\"delta\":{{\"content\":\"{big_text}\"}}}}]}}\n\n"
        );
        let upstream_response = hyper::Response::new(delta_frame).into();
        let response = StreamingProxyResponse {
            status: 200,
            headers,
            upstream_response,
            state: state.clone(),
            budget_provider: provider,
            record_usage: true,
            api_format: Some("openai".to_owned()),
            charge_estimate: StreamChargeEstimate {
                request_model: Some("gpt-4o".to_owned()),
                input_bytes: 40_000,
                reserved_output_tokens: None,
            },
            cost_guard: PendingCostGuard::new(
                state.provider_pending_counter(provider),
                Some(state.pending_cost.clone()),
                100,
            )
            .unwrap(),
            offline_owner: None,
            max_body: DEFAULT_MAX_BODY_BYTES,
        };
        let task = tokio::spawn(async move { response.stream_to(&mut writer, false).await });
        let mut data = vec![0u8; capacity];
        reader.read_exact(&mut data).await.unwrap();
        drop(reader);
        assert!(task.await.unwrap().is_err());
        assert_eq!(state.pending_cost_for(provider), 0);
        let spent = state
            .budget_tracker
            .lock()
            .unwrap()
            .status(provider)
            .session_spent_cents;
        assert!(
            spent > 0,
            "cancelled stream without final usage must still reconcile non-zero spend, got {spent}"
        );
    }

    #[test]
    fn streaming_reconciliation_preserves_partial_usage_and_charges_missing_output() {
        let mut processor = crate::sse::SseStreamingProcessor::new();
        processor.push_bytes(b"event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":1}}}\n\n").unwrap();
        processor
            .push_bytes(b"data: {\"delta\":{\"text\":\"sixteen letters \"}}\n\n")
            .unwrap();
        let mut estimate = StreamChargeEstimate {
            request_model: None,
            input_bytes: 4000,
            reserved_output_tokens: None,
        };
        let charge = |estimate: &StreamChargeEstimate,
                      processor: &crate::sse::SseStreamingProcessor| {
            estimate
                .reconcile(
                    200,
                    BudgetProvider::Anthropic,
                    processor,
                    Some("anthropic"),
                    false,
                )
                .unwrap()
        };
        let usage = charge(&estimate, &processor);
        assert_eq!(usage.input_tokens, 1000);
        assert_eq!(usage.output_tokens, 16);
        estimate.reserved_output_tokens = Some(8000);
        assert_eq!(charge(&estimate, &processor).output_tokens, 8000);
        processor
            .push_bytes(b"event: message_delta\ndata: {\"usage\":{\"output_tokens\":3}}\n\n")
            .unwrap();
        assert_eq!(charge(&estimate, &processor).output_tokens, 3);
        assert!(estimate
            .reconcile(
                429,
                BudgetProvider::Anthropic,
                &crate::sse::SseStreamingProcessor::new(),
                None,
                false
            )
            .is_none());
    }

    #[test]
    fn anthropic_output_only_usage_estimates_only_missing_uncached_input() {
        let estimate = StreamChargeEstimate {
            request_model: Some("claude-sonnet-4-6".into()),
            input_bytes: 4000,
            reserved_output_tokens: Some(8000),
        };
        for (input, uncached) in [(None, 2200), (Some(0), 0), (Some(42), 42)] {
            let mut usage = serde_json::json!({
                "output_tokens": 7,
                "cache_creation": { "ephemeral_5m_input_tokens": 300, "ephemeral_1h_input_tokens": 500 },
                "cache_read_input_tokens": 1000
            });
            if let Some(input) = input {
                usage["input_tokens"] = serde_json::json!(input);
            }
            let mut processor = crate::sse::SseStreamingProcessor::new();
            let start = serde_json::json!({"type":"message_start", "message":{"usage":usage}});
            processor
                .push_bytes(format!("data: {start}\n\n").as_bytes())
                .unwrap();
            let charge = |provider, processor: &crate::sse::SseStreamingProcessor| {
                estimate
                    .reconcile(200, provider, processor, None, false)
                    .unwrap()
            };
            let partial = charge(BudgetProvider::Anthropic, &processor);
            assert_eq!(partial.input_tokens, uncached);
            assert_eq!(partial.output_tokens, 8000);
            processor
                .push_bytes(b"event: message_delta\ndata: {\"usage\":{\"output_tokens\":7}}\n\n")
                .unwrap();
            for (provider, expected_input) in [
                (BudgetProvider::Anthropic, uncached),
                (BudgetProvider::Custom, uncached + 1000),
            ] {
                let final_usage = charge(provider, &processor);
                assert_eq!(
                    (final_usage.input_tokens, final_usage.output_tokens),
                    (expected_input, 7)
                );
                assert_eq!(final_usage.cache_read_tokens, 1000);
                assert_eq!(final_usage.cache_creation_tokens, 300);
                assert_eq!(final_usage.cache_creation_1h_tokens, 500);
            }
        }
    }

    #[tokio::test]
    async fn disconnect_before_headers_settles_blocking_allowance_to_disk() {
        let config = BudgetConfig::default();
        let provider = BudgetProvider::OpenAI;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("budget.json");
        let state = HandlerState::new(
            reqwest::Client::new(),
            BudgetTracker::new(&config),
            config.clone(),
            ProxyConfig::default(),
        )
        .with_state_file(path.clone());
        let response = StreamingProxyResponse {
            status: 200,
            headers: vec![],
            upstream_response: hyper::Response::new("").into(),
            state: state.clone(),
            budget_provider: provider,
            record_usage: true,
            api_format: Some("openai".into()),
            charge_estimate: StreamChargeEstimate {
                request_model: Some("gpt-4o".into()),
                input_bytes: 40_000,
                reserved_output_tokens: Some(10_000),
            },
            cost_guard: PendingCostGuard::new(
                state.provider_pending_counter(provider),
                Some(state.pending_cost.clone()),
                20,
            )
            .unwrap(),
            offline_owner: None,
            max_body: DEFAULT_MAX_BODY_BYTES,
        };
        let (mut writer, reader) = tokio::io::duplex(8);
        drop(reader);
        assert!(response.stream_to(&mut writer, false).await.is_err());
        assert_eq!(state.pending_cost_for(provider), 0);
        let ledger = BudgetTracker::load_from_file(&path, &config).unwrap();
        assert_eq!(ledger.status(provider).session_spent_cents, 20);
    }

    #[test]
    fn test_request_body_size_limits() {
        let big = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/chat/completions",
            vec![0u8; 11 * 1024 * 1024],
        );
        let err = check_request_body_size(&big, DEFAULT_MAX_BODY_BYTES).unwrap_err();
        assert_eq!(err.status_code(), 413);

        let small = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/chat/completions",
            vec![0u8; 1024],
        );
        assert!(check_request_body_size(&small, DEFAULT_MAX_BODY_BYTES).is_ok());

        let exact = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/chat/completions",
            vec![0u8; 1000],
        );
        assert!(check_request_body_size(&exact, 1000).is_ok());
    }

    #[test]
    fn test_response_hop_by_hop_headers_stripped() {
        assert!(!is_forwardable_response_header("transfer-encoding"));
        assert!(!is_forwardable_response_header("Transfer-Encoding"));
        assert!(!is_forwardable_response_header("connection"));
        assert!(!is_forwardable_response_header("keep-alive"));
        assert!(!is_forwardable_response_header("upgrade"));
        assert!(!is_forwardable_response_header("trailer"));
        assert!(!is_forwardable_response_header("te"));
        assert!(!is_forwardable_response_header("proxy-authenticate"));
        assert!(!is_forwardable_response_header("proxy-authorization"));

        assert!(is_forwardable_response_header("content-type"));
        assert!(is_forwardable_response_header("content-length"));
        assert!(is_forwardable_response_header("x-request-id"));
    }

    #[test]
    fn test_model_allowlist_json_and_gemini_path() {
        let mut providers = HashMap::new();
        providers.insert(
            "openai".to_owned(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["gpt-4o-mini".to_owned()]),
                ..ProviderBudgetConfig::default()
            },
        );
        providers.insert(
            "google".to_owned(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["gemini-2.5-flash*".to_owned()]),
                ..ProviderBudgetConfig::default()
            },
        );
        let config = BudgetConfig {
            providers,
            ..BudgetConfig::default()
        };

        let openai_blocked = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/chat/completions",
            br#"{"model": "gpt-4o", "messages": []}"#.to_vec(),
        );
        let model = extract_request_model(&openai_blocked);
        assert!(check_model_allowlist(
            &openai_blocked,
            BudgetProvider::OpenAI,
            "OpenAI",
            model.as_deref(),
            &config
        )
        .is_err());

        // Gemini model extracted from URL path!
        let gemini_blocked = make_req(
            Provider::Google,
            "POST",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            br#"{"contents": []}"#.to_vec(),
        );
        let gemini_model = extract_request_model(&gemini_blocked);
        assert_eq!(gemini_model.as_deref(), Some("gemini-2.5-pro"));
        assert!(check_model_allowlist(
            &gemini_blocked,
            BudgetProvider::Google,
            "Google",
            gemini_model.as_deref(),
            &config
        )
        .is_err());

        let gemini_allowed = make_req(
            Provider::Google,
            "POST",
            "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash-001:streamGenerateContent",
            br#"{"contents": []}"#.to_vec(),
        );
        let gemini_ok_model = extract_request_model(&gemini_allowed);
        assert_eq!(gemini_ok_model.as_deref(), Some("gemini-2.5-flash-001"));
        assert!(check_model_allowlist(
            &gemini_allowed,
            BudgetProvider::Google,
            "Google",
            gemini_ok_model.as_deref(),
            &config
        )
        .is_ok());
    }

    #[test]
    fn egress_uses_effective_rules_and_custom_patterns() {
        use sanctum_types::config::{
            CustomSecretPattern, PolicyAction, PolicyRule, RuleScope, SanctumConfig,
        };
        let mut config = SanctumConfig::default();
        config.secrets.custom_patterns.push(CustomSecretPattern {
            id: "internal".into(),
            name: "internal".into(),
            regex: "ACME-[0-9]+".into(),
            action: PolicyAction::Redact,
        });
        let request = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/responses",
            br#"{"input":"ACME-125 ACME-312"}"#.to_vec(),
        );
        let policy = crate::egress::EgressPolicy::compile(&config).unwrap();
        assert_eq!(
            policy.prepare_request(&request).unwrap(),
            br#"{"input":"[REDACTED] [REDACTED]"}"#
        );

        let escaped = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/responses",
            br#"{"input":"ACME-\u0031\u0032\u0035"}"#.to_vec(),
        );
        assert_eq!(
            policy.prepare_request(&escaped).unwrap(),
            br#"{"input":"[REDACTED]"}"#
        );

        config.rules.push(PolicyRule {
            id: "deny-secrets".into(),
            scope: RuleScope::Proxy,
            when: "has_secret".into(),
            action: PolicyAction::Block,
            message: None,
        });
        let policy = crate::egress::EgressPolicy::compile(&config).unwrap();
        assert!(matches!(
            policy.prepare_request(&request),
            Err(ProxyError::PolicyBlocked { .. })
        ));

        config.rules.clear();
        config.secrets.action_on_proxy_egress = PolicyAction::Block;
        let policy = crate::egress::EgressPolicy::compile(&config).unwrap();
        let encoded = make_req(Provider::OpenAi, "POST", "/v1/responses", b"body".to_vec());
        let encoded = ProxyRequest {
            headers: vec![("Content-Encoding".into(), "gzip".into())],
            ..encoded
        };
        assert!(matches!(
            policy.prepare_request(&encoded),
            Err(ProxyError::PolicyBlocked { .. })
        ));
    }

    #[test]
    fn model_allowlist_requires_identity_on_writes_and_uses_path_deployments() {
        let mut config = BudgetConfig::default();
        config.providers.insert(
            "google".into(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["gemini-2.5-flash".into()]),
                ..Default::default()
            },
        );
        let model_path = make_req(
            Provider::Google,
            "POST",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            br#"{"model":"gemini-2.5-flash","contents":[]}"#.to_vec(),
        );
        assert_eq!(
            extract_request_model(&model_path).as_deref(),
            Some("gemini-2.5-pro")
        );
        let write = make_req(Provider::Google, "POST", "/v1/responses", b"{}".to_vec());
        assert!(
            check_model_allowlist(&write, BudgetProvider::Google, "Google", None, &config).is_err()
        );
        let metadata = make_req(Provider::Google, "GET", "/v1/models", Vec::new());
        assert!(
            check_model_allowlist(&metadata, BudgetProvider::Google, "Google", None, &config)
                .is_ok()
        );
    }

    #[test]
    fn test_inject_openai_stream_options() {
        let input = br#"{"model":"gpt-4o","stream":true,"messages":[]}"#.to_vec();
        let output =
            maybe_inject_openai_stream_options(Provider::OpenAi, "/v1/chat/completions", input);
        let parsed: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(parsed["stream_options"]["include_usage"], true);

        // Non-streaming requests are untouched.
        let non_stream = br#"{"model":"gpt-4o","stream":false,"messages":[]}"#.to_vec();
        let out2 = maybe_inject_openai_stream_options(
            Provider::OpenAi,
            "/v1/chat/completions",
            non_stream.clone(),
        );
        assert_eq!(out2, non_stream);

        // Anthropic requests are untouched.
        let anth = br#"{"model":"claude-sonnet-4-6","stream":true,"messages":[]}"#.to_vec();
        let out3 =
            maybe_inject_openai_stream_options(Provider::Anthropic, "/v1/messages", anth.clone());
        assert_eq!(out3, anth);
    }

    #[test]
    fn test_pending_cost_guard_never_leaks_on_defuse_or_drop() {
        let provider_counter = Arc::new(AtomicU64::new(0));
        let global_counter = Arc::new(AtomicU64::new(0));

        // Success path: defuse MUST decrement both counters and Drop must NOT double-decrement.
        {
            let guard = PendingCostGuard::new(
                Arc::clone(&provider_counter),
                Some(Arc::clone(&global_counter)),
                100,
            )
            .unwrap();
            assert_eq!(provider_counter.load(Ordering::SeqCst), 100);
            assert_eq!(global_counter.load(Ordering::SeqCst), 100);
            guard.defuse();
            assert_eq!(provider_counter.load(Ordering::SeqCst), 0);
            assert_eq!(global_counter.load(Ordering::SeqCst), 0);
        }
        assert_eq!(provider_counter.load(Ordering::SeqCst), 0);
        assert_eq!(global_counter.load(Ordering::SeqCst), 0);

        // Error path: drop without defuse decrements once.
        {
            let _guard = PendingCostGuard::new(
                Arc::clone(&provider_counter),
                Some(Arc::clone(&global_counter)),
                100,
            )
            .unwrap();
            assert_eq!(provider_counter.load(Ordering::SeqCst), 100);
        }
        assert_eq!(provider_counter.load(Ordering::SeqCst), 0);
        assert_eq!(global_counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_per_provider_pending_costs_isolated() {
        let client = build_shared_client().unwrap();
        let state = HandlerState::new(
            client,
            BudgetTracker::new(&BudgetConfig::default()),
            BudgetConfig::default(),
            ProxyConfig::default(),
        );

        let openai_ctr = state.provider_pending_counter(BudgetProvider::OpenAI);
        let _guard = PendingCostGuard::new(
            openai_ctr,
            Some(Arc::clone(&state.pending_cost)),
            PENDING_COST_ESTIMATE,
        )
        .unwrap();

        assert_eq!(
            state.pending_cost_for(BudgetProvider::OpenAI),
            PENDING_COST_ESTIMATE
        );
        assert_eq!(state.pending_cost_for(BudgetProvider::Anthropic), 0);
    }

    #[test]
    fn test_binary_response_body_never_corrupted_by_from_utf8_lossy() {
        // Simulated PNG header + arbitrary non-UTF-8 bytes.
        let png_bytes = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE, 0x80,
        ];
        let result = redact_response_body_aware(png_bytes.clone(), Some("image/png"), None);
        assert_eq!(
            result, png_bytes,
            "binary image bytes must not be corrupted with U+FFFD"
        );

        // Encoded gzip bytes with Content-Encoding: gzip must not be corrupted.
        let gzip_bytes = vec![0x1F, 0x8B, 0x08, 0x00, 0xFF, 0xAB, 0xCD];
        let result2 =
            redact_response_body_aware(gzip_bytes.clone(), Some("application/json"), Some("gzip"));
        assert_eq!(result2, gzip_bytes);

        // Adversarial mixed invalid UTF-8 + secret without binary Content-Type STILL redacted!
        let mut mixed = b"prefix ".to_vec();
        mixed.push(0xFF);
        mixed.extend_from_slice(b" sk-abcdefghijklmnopqrstuvwxyz suffix");
        let redacted = redact_response_body(mixed);
        assert!(!String::from_utf8_lossy(&redacted).contains("sk-abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn test_error_response_structures() {
        let err = ProxyError::PayloadTooLarge {
            reason: "too big".to_owned(),
        };
        let resp = error_response(&err);
        assert_eq!(resp.status, 413);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["error"]["type"].as_str(), Some("payload_too_large"));
    }

    #[test]
    fn test_stream_flag_detection() {
        assert!(request_body_has_stream_flag(
            br#"{"model": "gpt-4o", "stream": true}"#
        ));
        assert!(!request_body_has_stream_flag(
            br#"{"model": "gpt-4o", "stream": false}"#
        ));
        assert!(!request_body_has_stream_flag(b""));
        assert!(!request_body_has_stream_flag(b"not json"));
    }

    #[test]
    fn output_reservations_match_wire_caps_and_candidate_counts() {
        for (path, body, total) in [
            (
                "/v1/chat/completions",
                r#"{"n":3,"max_completion_tokens":500}"#,
                1500,
            ),
            (
                "/v1/completions",
                r#"{"best_of":3,"prompt":["one","two"],"max_tokens":100}"#,
                600,
            ),
            (
                "/v1beta/models/gemini:generateContent",
                r#"{"generation_config":{"candidate_count":2,"max_output_tokens":400}}"#,
                800,
            ),
        ] {
            let req = make_req(Provider::OpenAi, "POST", path, body.as_bytes().to_vec());
            assert_eq!(generation_reservation(&req, true), (total, None));
        }
        let req = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/responses",
            br#"{"input":"hello"}"#.to_vec(),
        );
        let (bound, capped) = generation_reservation(&req, true);
        let json: serde_json::Value = serde_json::from_slice(&capped.unwrap()).unwrap();
        assert_eq!(json["max_output_tokens"], bound);
    }

    #[test]
    fn reservation_overflow_rolls_back_provider_without_wrapping_total() {
        let provider = Arc::new(AtomicU64::new(5));
        let total = Arc::new(AtomicU64::new(u64::MAX));
        assert!(PendingCostGuard::new(Arc::clone(&provider), Some(Arc::clone(&total)), 1).is_err());
        assert_eq!(provider.load(Ordering::SeqCst), 5);
        assert_eq!(total.load(Ordering::SeqCst), u64::MAX);
    }

    #[test]
    fn dynamic_pending_reservation_scales_with_model_and_max_tokens() {
        let cfg = BudgetConfig::default();

        // Expensive model + large max_tokens reserves far more than the old fixed $1!
        let expensive_req = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/responses",
            br#"{"model":"gpt-5.4-pro","max_output_tokens":64000,"input":"hello"}"#.to_vec(),
        );
        let expensive_est = estimate_request_pending_cents(
            &expensive_req,
            BudgetProvider::OpenAI,
            Some("gpt-5.4-pro"),
            &cfg,
        );
        // 64k output tokens * $180/M = $11.52 = 1152c+
        assert!(
            expensive_est >= 1152,
            "expected >= 1152c for gpt-5.4-pro 64k max_output_tokens, got {expensive_est}c"
        );

        // Cheap model + small max_tokens reserves a small accurate bound (not an artificial $1 penalty).
        let cheap_req = make_req(
            Provider::OpenAi,
            "POST",
            "/v1/chat/completions",
            br#"{"model":"gpt-4o-mini","max_tokens":500,"messages":[]}"#.to_vec(),
        );
        let cheap_est = estimate_request_pending_cents(
            &cheap_req,
            BudgetProvider::OpenAI,
            Some("gpt-4o-mini"),
            &cfg,
        );
        assert_eq!(cheap_est, 1);

        // GET requests reserve 0 cents.
        let get_req = make_req(Provider::OpenAi, "GET", "/v1/models", Vec::new());
        assert_eq!(
            estimate_request_pending_cents(&get_req, BudgetProvider::OpenAI, None, &cfg),
            0
        );
    }
}

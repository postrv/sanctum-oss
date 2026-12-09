//! Transparent HTTP/HTTPS MITM and Gateway proxy for LLM API budget enforcement
//! and credential redaction.
//!
//! The proxy sits between developer tools and LLM API endpoints (`OpenAI`,
//! Anthropic, Google Gemini/Vertex AI, xAI, `DeepSeek`, Groq, Mistral, Cohere,
//! `OpenRouter`, Azure `OpenAI`, AWS Bedrock, and user-configured `custom_hosts`).
//!
//! # Security invariants
//!
//! - Binds to localhost (`127.0.0.1` / `::1`) only (never `0.0.0.0`)
//! - CA private keys are zeroized on drop, redacted in `Debug`, written with 0o600 + `O_NOFOLLOW`,
//!   and generated with X.509 Name Constraints restricting permitted DNS subtrees
//! - Request headers (including API keys) and query strings are NEVER logged
//! - Only LLM API hosts are MITM-intercepted; blind tunnels are port-restricted and SSRF-validated
//!   BEFORE returning `200 Connection Established`
//! - Request and response bodies (including split SSE streaming deltas) are redacted without
//!   corrupting binary payloads
//! - Hop-by-hop and duplicate `Content-Length` headers are stripped

pub mod ca;
pub mod connect;
mod egress;
pub mod error;
pub mod handler;
pub mod provider;
pub mod registry_firewall;
pub mod routing;
pub mod server;
pub(crate) mod sse;
pub mod usage;

pub use ca::CaIdentity;
pub use connect::{CachedSiteCert, ConnectAction, ConnectState};
pub use error::ProxyError;
pub use handler::{DaemonIpcSync, HandlerState, ProxyRequest, ProxyResponse};
pub use provider::{identify_host_with_config, identify_provider, Provider, ResolvedHost};
pub use registry_firewall::RegistryUpstreamOverride;
pub use routing::{resolve_upstream, resolve_upstream_for_host};
pub use server::ProxyServer;

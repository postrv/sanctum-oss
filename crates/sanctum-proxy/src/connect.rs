//! CONNECT tunnel handling for the HTTP proxy.
//!
//! Handles HTTP CONNECT requests by either:
//! - Blind-forwarding non-LLM traffic (TCP relay with no inspection, port-restricted)
//! - MITM-intercepting LLM API traffic (TLS termination, HTTP/1.1 Keep-Alive,
//!   chunked transfer decoding, request/response inspection, usage tracking)
//!
//! # Security invariants
//!
//! - Private/reserved IPv4 & IPv6 addresses (including multicast, 6to4 relay,
//!   NAT64, IPv4-mapped IPv6, site-local, discard, benchmarking) are blocked
//! - DNS resolution and SSRF validation happen BEFORE sending `200 Connection Established`
//! - Pre-validated `SocketAddr`s are pinned with `reqwest::ClientBuilder::resolve_to_addrs`
//!   so all resolved IPs are preserved without DNS rebinding TOCTOU
//! - Blind tunnels are restricted to `ProxyConfig.allow_blind_tunnel_ports` (default `[443]`)
//! - CL-CL and CL-TE request smuggling are detected and rejected
//! - Cached site certificates expire automatically before their 24-hour validity window ends

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Method, Request, Response};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::ca::CaIdentity;
use crate::error::ProxyError;
use crate::handler::HandlerState;
#[cfg(test)]
use crate::provider::should_intercept;
use crate::provider::{identify_host_with_config, normalize_hostname, ResolvedHost};

/// Maximum body size for MITM-intercepted requests (10 MB).
const MAX_MITM_BODY_SIZE: usize = 10 * 1024 * 1024;

/// Maximum header size (64 KB, generous for LLM API requests).
pub(crate) const MAX_HEADER_SIZE: usize = 64 * 1024;

/// Timeout for reading a single MITM request once bytes start arriving (30 seconds).
const MITM_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for the TCP connect phase of blind tunnels (10 seconds).
const BLIND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for blind tunnel relay (10 minutes for long-running API calls).
const BLIND_TUNNEL_TIMEOUT: Duration = Duration::from_secs(600);

/// Header boundary marker.
pub(crate) const HEADER_BOUNDARY: &[u8] = b"\r\n\r\n";

/// Maximum number of entries in the TLS certificate cache.
pub const MAX_CERT_CACHE_SIZE: usize = 100;

/// Cache TTL for generated site certificates (23 hours, evicting 1h before 24h cert expiry).
const SITE_CERT_CACHE_TTL: Duration = Duration::from_secs(23 * 60 * 60);

/// Parsed HTTP request components: (method, path, query, headers, body, `http_version`).
pub(crate) type ParsedHttpRequest = (
    String,
    String,
    Option<String>,
    Vec<(String, String)>,
    Vec<u8>,
    String,
);

/// Parsed HTTP header-only components: (method, path, query, headers, `http_version`).
pub(crate) type ParsedHttpHeaders = (
    String,
    String,
    Option<String>,
    Vec<(String, String)>,
    String,
);

/// A cached generated site certificate with an expiration timestamp.
#[derive(Clone)]
pub struct CachedSiteCert {
    /// Site certificate DER bytes.
    pub cert_der: CertificateDer<'static>,
    /// Site private key PKCS#8 DER bytes.
    pub key_der_bytes: Vec<u8>,
    /// Instant at which this cached entry expires and must be regenerated.
    pub expires_at: Instant,
}

impl std::fmt::Debug for CachedSiteCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedSiteCert")
            .field("cert_der_len", &self.cert_der.len())
            .field("key_der_bytes", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Shared state for the CONNECT handler, including the CA for MITM.
#[derive(Clone)]
pub struct ConnectState {
    /// The handler state with budget tracker, client, etc.
    pub handler: HandlerState,
    /// The CA identity for signing site certificates.
    pub ca: Arc<CaIdentity>,
    /// Cache of generated site certificates keyed by normalized domain.
    pub cert_cache: Arc<DashMap<String, CachedSiteCert>>,
    /// Optional extra root CA certificate trusted by the upstream `reqwest::Client`
    /// (used in local integration tests with self-signed upstream mock servers).
    pub upstream_extra_ca_pem: Option<Arc<Vec<u8>>>,
    /// Optional forced upstream socket override for deterministic local tests.
    pub upstream_addr_override: Option<SocketAddr>,
    /// Optional forced upstream scheme override (e.g. `"http"` for local plaintext mocks).
    pub upstream_scheme_override: Option<String>,
}

impl std::fmt::Debug for ConnectState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectState")
            .field("handler", &self.handler)
            .field("ca", &self.ca)
            .field("cert_cache_size", &self.cert_cache.len())
            .field(
                "has_upstream_extra_ca",
                &self.upstream_extra_ca_pem.is_some(),
            )
            .field("upstream_addr_override", &self.upstream_addr_override)
            .field("upstream_scheme_override", &self.upstream_scheme_override)
            .finish()
    }
}

impl ConnectState {
    /// Create a new `ConnectState` with the given handler state and CA identity.
    #[must_use]
    pub fn new(handler: HandlerState, ca: CaIdentity) -> Self {
        Self {
            handler,
            ca: Arc::new(ca),
            cert_cache: Arc::new(DashMap::new()),
            upstream_extra_ca_pem: None,
            upstream_addr_override: None,
            upstream_scheme_override: None,
        }
    }

    /// Get or generate a site certificate for the given domain, evicting expired entries.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::CaGeneration` if certificate generation fails.
    pub fn get_or_generate_site_cert(
        &self,
        domain: &str,
    ) -> Result<(CertificateDer<'static>, Vec<u8>), ProxyError> {
        let normalized = normalize_hostname(domain);
        let now = Instant::now();

        if let Some(cached) = self.cert_cache.get(&normalized) {
            if now < cached.expires_at {
                return Ok((cached.cert_der.clone(), cached.key_der_bytes.clone()));
            }
            drop(cached);
            self.cert_cache.remove(&normalized);
        }

        // Evict expired entries before checking capacity.
        if self.cert_cache.len() >= MAX_CERT_CACHE_SIZE {
            self.cert_cache.retain(|_, v| now < v.expires_at);
            if self.cert_cache.len() >= MAX_CERT_CACHE_SIZE {
                tracing::warn!(
                    capacity = MAX_CERT_CACHE_SIZE,
                    "cert cache at capacity, clearing all entries"
                );
                self.cert_cache.clear();
            }
        }

        let (cert, key_bytes) = crate::ca::generate_site_cert(&self.ca, &normalized)?;
        self.cert_cache.insert(
            normalized,
            CachedSiteCert {
                cert_der: cert.clone(),
                key_der_bytes: key_bytes.clone(),
                expires_at: now + SITE_CERT_CACHE_TTL,
            },
        );
        Ok((cert, key_bytes))
    }
}

/// Check whether an IP address is private, reserved, or otherwise
/// unsuitable for outbound proxy connections.
#[must_use]
pub const fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// Check whether an IPv4 address is private or reserved.
///
/// Covers:
/// - `0.0.0.0/8` (this network)
/// - `10.0.0.0/8` (RFC 1918)
/// - `100.64.0.0/10` (CGNAT, RFC 6598)
/// - `127.0.0.0/8` (loopback)
/// - `169.254.0.0/16` (link-local / cloud IMDS)
/// - `172.16.0.0/12` (RFC 1918)
/// - `192.0.0.0/24` (IETF protocol assignments)
/// - `192.0.2.0/24` (TEST-NET-1, RFC 5737)
/// - `192.88.99.0/24` (6to4 relay anycast, RFC 3068 / RFC 7526)
/// - `192.168.0.0/16` (RFC 1918)
/// - `198.18.0.0/15` (benchmarking, RFC 2544)
/// - `198.51.100.0/24` (TEST-NET-2, RFC 5737)
/// - `203.0.113.0/24` (TEST-NET-3, RFC 5737)
/// - `224.0.0.0/4` (multicast, RFC 5771)
/// - `240.0.0.0/4` (Class E / reserved)
/// - `255.255.255.255/32` (broadcast)
#[must_use]
pub const fn is_private_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    let mask_10bit: u8 = 0xC0;
    let mask_12bit: u8 = 0xF0;
    let mask_15bit: u8 = 0xFE;
    // 0.0.0.0/8 -- "this" network
    octets[0] == 0
    // 10.0.0.0/8 -- RFC 1918 private
    || octets[0] == 10
    // 100.64.0.0/10 -- CGNAT (RFC 6598)
    || (octets[0] == 100 && (octets[1] & mask_10bit) == 64)
    // 127.0.0.0/8 -- loopback
    || octets[0] == 127
    // 169.254.0.0/16 -- link-local
    || (octets[0] == 169 && octets[1] == 254)
    // 172.16.0.0/12 -- RFC 1918 private
    || (octets[0] == 172 && (octets[1] & mask_12bit) == 16)
    // 192.0.0.0/24 -- IETF protocol assignments
    || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
    // 192.0.2.0/24 -- TEST-NET-1 (RFC 5737)
    || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
    // 192.88.99.0/24 -- 6to4 relay anycast (RFC 3068)
    || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
    // 192.168.0.0/16 -- RFC 1918 private
    || (octets[0] == 192 && octets[1] == 168)
    // 198.18.0.0/15 -- benchmarking (RFC 2544)
    || (octets[0] == 198 && (octets[1] & mask_15bit) == 18)
    // 198.51.100.0/24 -- TEST-NET-2 (RFC 5737)
    || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
    // 203.0.113.0/24 -- TEST-NET-3 (RFC 5737)
    || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    // 224.0.0.0/4 -- multicast (RFC 5771)
    || (octets[0] & mask_12bit) == 224
    // 240.0.0.0/4 -- Class E (reserved for future use)
    || (octets[0] & mask_12bit) == 240
    // 255.255.255.255 -- broadcast
    || (octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255)
}

/// Check whether an IPv6 address is private or reserved.
///
/// Covers:
/// - `::1` (loopback) and `::` (unspecified)
/// - `::ffff:0:0/96` (IPv4-mapped IPv6 — blocked unconditionally)
/// - `::x.x.x.x` (deprecated IPv4-compatible IPv6 embedding private IPv4)
/// - `64:ff9b::/96` (NAT64 well-known prefix, RFC 6052)
/// - `64:ff9b:1::/48` (NAT64 local-use prefix, RFC 8215)
/// - `100::/64` (discard-only prefix, RFC 6666)
/// - `2001:0000::/32` (Teredo embedding private IPv4)
/// - `2001:2::/48` (benchmarking, RFC 5180)
/// - `2001:db8::/32` (documentation, RFC 3849)
/// - `2002::/16` (6to4 embedding private IPv4)
/// - `fc00::/7` (unique-local, RFC 4193)
/// - `fe80::/10` (link-local)
/// - `fec0::/10` (deprecated site-local, RFC 3879)
/// - `ff00::/8` (multicast)
#[must_use]
pub const fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    let first_segment = segments[0];

    // ::ffff:0:0/96 -- IPv4-mapped IPv6 (blocked unconditionally to prevent dual-stack bypass).
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0xFFFF
    {
        return true;
    }

    // 64:ff9b::/96 -- NAT64 well-known prefix (RFC 6052).
    if segments[0] == 0x0064
        && segments[1] == 0xFF9B
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        return true;
    }

    // 64:ff9b:1::/48 -- NAT64 local-use prefix (RFC 8215).
    if segments[0] == 0x0064 && segments[1] == 0xFF9B && segments[2] == 0x0001 {
        return true;
    }

    // 100::/64 -- discard-only prefix (RFC 6666).
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return true;
    }

    // 2001:2::/48 -- benchmarking (RFC 5180).
    if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0 {
        return true;
    }

    // IPv4-compatible addresses (::x.x.x.x, deprecated RFC 4291).
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
        && (segments[6] != 0 || segments[7] > 1)
    {
        let hi = segments[6];
        let lo = segments[7];
        let compat = Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xFF) as u8,
            (lo >> 8) as u8,
            (lo & 0xFF) as u8,
        );
        return is_private_ipv4(&compat);
    }

    // 6to4 addresses (2002::/16) -- embed an IPv4 address in segments[1..2].
    if first_segment == 0x2002 {
        let hi = segments[1];
        let lo = segments[2];
        let embedded = Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xFF) as u8,
            (lo >> 8) as u8,
            (lo & 0xFF) as u8,
        );
        return is_private_ipv4(&embedded);
    }

    // Teredo addresses (2001:0000::/32) -- embed obfuscated IPv4 in last 32 bits.
    if first_segment == 0x2001 && segments[1] == 0x0000 {
        let hi = segments[6] ^ 0xFFFF;
        let lo = segments[7] ^ 0xFFFF;
        let embedded = Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xFF) as u8,
            (lo >> 8) as u8,
            (lo & 0xFF) as u8,
        );
        return is_private_ipv4(&embedded);
    }

    // Documentation prefix (2001:db8::/32, RFC 3849).
    if first_segment == 0x2001 && segments[1] == 0x0DB8 {
        return true;
    }

    // Multicast (ff00::/8).
    if (first_segment & 0xFF00) == 0xFF00 {
        return true;
    }

    let link_local_mask: u16 = 0xFFC0;
    let link_local_prefix: u16 = 0xFE80;
    let site_local_prefix: u16 = 0xFEC0;
    let unique_local_mask: u16 = 0xFE00;
    let unique_local_prefix: u16 = 0xFC00;

    // ::1 -- loopback
    ip.is_loopback()
    // fe80::/10 -- link-local
    || (first_segment & link_local_mask) == link_local_prefix
    // fec0::/10 -- deprecated site-local (RFC 3879)
    || (first_segment & link_local_mask) == site_local_prefix
    // fc00::/7 -- unique local (RFC 4193)
    || (first_segment & unique_local_mask) == unique_local_prefix
    // :: (unspecified)
    || ip.is_unspecified()
}

/// Resolve a hostname to socket addresses and validate that none are private or reserved.
///
/// # Errors
///
/// Returns `ProxyError::DnsResolutionFailed` if DNS lookup yields no results.
/// Returns `ProxyError::SsrfBlocked` if any resolved address is private/reserved.
pub async fn resolve_and_validate(host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
    resolve_with_policy(host, port, false).await
}

/// Resolve a hostname to socket addresses, optionally permitting private/loopback IPs
/// when explicitly enabled via `CustomProxyHost::allow_private_ip`.
///
/// # Errors
///
/// Returns `ProxyError::DnsResolutionFailed` or `ProxyError::SsrfBlocked`.
pub async fn resolve_with_policy(
    host: &str,
    port: u16,
    allow_private_ip: bool,
) -> Result<Vec<SocketAddr>, ProxyError> {
    let clean_host = normalize_hostname(host);
    let lookup_target = format!("{clean_host}:{port}");
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        BLIND_CONNECT_TIMEOUT,
        tokio::net::lookup_host(&lookup_target),
    )
    .await
    .map_err(|_| ProxyError::DnsResolutionFailed {
        host: clean_host.clone(),
    })?
    .map_err(|_| ProxyError::DnsResolutionFailed {
        host: clean_host.clone(),
    })?
    .collect();

    if addrs.is_empty() {
        return Err(ProxyError::DnsResolutionFailed { host: clean_host });
    }

    if !allow_private_ip {
        for addr in &addrs {
            if is_private_ip(&addr.ip()) {
                return Err(ProxyError::SsrfBlocked { host: clean_host });
            }
        }
    }

    Ok(addrs)
}

/// Connect to one of the pre-validated socket addresses.
///
/// # Errors
///
/// Returns `ProxyError::ConnectFailed` if no address could be reached.
pub async fn connect_validated(host: &str, addrs: &[SocketAddr]) -> Result<TcpStream, ProxyError> {
    for addr in addrs {
        match tokio::time::timeout(BLIND_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                tracing::debug!(
                    addr = %addr,
                    error = %e,
                    "connection attempt failed, trying next address"
                );
            }
            Err(_elapsed) => {
                tracing::debug!(
                    addr = %addr,
                    timeout_secs = BLIND_CONNECT_TIMEOUT.as_secs(),
                    "connection attempt timed out, trying next address"
                );
            }
        }
    }

    Err(ProxyError::ConnectFailed {
        host: host.to_owned(),
    })
}

/// Parse a CONNECT request's authority (`host:port` or `[ipv6]:port`) into host and port.
///
/// # Errors
///
/// Returns `ProxyError::InvalidPath` if the authority cannot be parsed.
pub fn parse_connect_authority(authority: &str) -> Result<(String, u16), ProxyError> {
    let authority = authority.trim();
    let colon_pos = authority
        .rfind(':')
        .ok_or_else(|| ProxyError::InvalidPath {
            reason: format!("CONNECT authority missing port: {authority}"),
        })?;

    let raw_host = &authority[..colon_pos];
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let port_str = &authority[colon_pos + 1..];
    let port = port_str
        .parse::<u16>()
        .map_err(|_| ProxyError::InvalidPath {
            reason: format!("CONNECT authority has invalid port: {authority}"),
        })?;

    if host.is_empty() || port == 0 {
        return Err(ProxyError::InvalidPath {
            reason: format!("CONNECT authority has empty host or port 0: {authority}"),
        });
    }

    Ok((host.to_owned(), port))
}

/// Determine whether a request is a CONNECT request.
#[must_use]
pub fn is_connect_request<T>(req: &Request<T>) -> bool {
    req.method() == Method::CONNECT
}

/// Handle a CONNECT request by determining whether to establish a blind tunnel
/// or perform MITM interception (respecting hostname normalization, `custom_hosts`,
/// and `allow_blind_tunnel_ports`).
///
/// # Errors
///
/// Returns `ProxyError::InvalidPath` if authority parsing fails or
/// `ProxyError::SsrfBlocked` if a blind tunnel targets a disallowed port.
pub fn handle_connect(
    req: &Request<Incoming>,
    state: &ConnectState,
) -> Result<ConnectAction, ProxyError> {
    let authority = req
        .uri()
        .authority()
        .map(std::string::ToString::to_string)
        .or_else(|| {
            req.uri().host().map(|h| {
                let port = req.uri().port_u16().unwrap_or(443);
                format!("{h}:{port}")
            })
        })
        .unwrap_or_default();

    let (raw_host, port) = if authority.is_empty() {
        let host_hdr = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if host_hdr.is_empty() {
            return Err(ProxyError::InvalidPath {
                reason: "CONNECT request missing authority".to_owned(),
            });
        }
        parse_connect_authority(host_hdr)?
    } else {
        parse_connect_authority(&authority)?
    };

    determine_action_with_config(&raw_host, port, &state.handler.proxy_config)
}

/// The action to take after validating a CONNECT request.
#[derive(Debug)]
pub enum ConnectAction {
    /// Blind TCP tunnel -- no inspection, no CA involvement.
    BlindTunnel {
        /// The upstream host to connect to.
        host: String,
        /// The upstream port.
        port: u16,
    },
    /// MITM interception for LLM API hosts.
    MitmIntercept {
        /// The normalized upstream host to intercept.
        host: String,
        /// The upstream port.
        port: u16,
    },
}

impl ConnectAction {
    /// Get the host from the action.
    #[must_use]
    pub fn host(&self) -> &str {
        match self {
            Self::BlindTunnel { host, .. } | Self::MitmIntercept { host, .. } => host,
        }
    }

    /// Get the port from the action.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::BlindTunnel { port, .. } | Self::MitmIntercept { port, .. } => *port,
        }
    }

    /// Whether this is a MITM interception action.
    #[must_use]
    pub const fn is_intercept(&self) -> bool {
        matches!(self, Self::MitmIntercept { .. })
    }
}

/// Determine what action to take based on the normalized host (built-in hosts).
#[cfg(test)]
fn determine_action(host: &str, port: u16) -> ConnectAction {
    let normalized = normalize_hostname(host);
    if should_intercept(&normalized) {
        ConnectAction::MitmIntercept {
            host: normalized,
            port,
        }
    } else {
        ConnectAction::BlindTunnel {
            host: normalized,
            port,
        }
    }
}

/// Determine what action to take considering `ProxyConfig.custom_hosts` and
/// `ProxyConfig.allow_blind_tunnel_ports`.
///
/// # Errors
///
/// Returns `ProxyError::SsrfBlocked` if a blind tunnel targets a port not in
/// `config.allow_blind_tunnel_ports`.
pub fn determine_action_with_config(
    host: &str,
    port: u16,
    config: &sanctum_types::config::ProxyConfig,
) -> Result<ConnectAction, ProxyError> {
    let normalized = normalize_hostname(host);
    if let Some(resolved) = identify_host_with_config(&normalized, config) {
        tracing::info!(
            host = %normalized,
            port = port,
            provider = ?resolved.provider,
            "CONNECT: MITM interception for LLM API host"
        );
        Ok(ConnectAction::MitmIntercept {
            host: normalized,
            port,
        })
    } else {
        if !config.allow_blind_tunnel_ports.contains(&port) {
            tracing::warn!(
                host = %normalized,
                port = port,
                allowed = ?config.allow_blind_tunnel_ports,
                "CONNECT: rejecting blind tunnel to disallowed port"
            );
            return Err(ProxyError::SsrfBlocked {
                host: format!("{normalized}:{port} (port not in allow_blind_tunnel_ports)"),
            });
        }
        tracing::debug!(
            host = %normalized,
            port = port,
            "CONNECT: blind tunnel for non-LLM host"
        );
        Ok(ConnectAction::BlindTunnel {
            host: normalized,
            port,
        })
    }
}

/// Perform a blind TCP tunnel relay between client and upstream (resolving & validating first).
///
/// # Errors
///
/// Returns `ProxyError` if validation, connection, or relay fails.
pub async fn blind_tunnel(client: TcpStream, host: &str, port: u16) -> Result<(), ProxyError> {
    let addrs = resolve_and_validate(host, port).await?;
    blind_tunnel_validated(client, host, port, &addrs).await
}

/// Perform a blind TCP tunnel relay using pre-validated `SocketAddr`s (validated BEFORE
/// sending `200 Connection Established`).
///
/// # Errors
///
/// Returns `ProxyError` if upstream connection or relay fails.
pub async fn blind_tunnel_validated(
    mut client: TcpStream,
    host: &str,
    port: u16,
    validated_addrs: &[SocketAddr],
) -> Result<(), ProxyError> {
    let mut upstream = connect_validated(host, validated_addrs).await?;

    let relay = async {
        let (mut client_read, mut client_write) = client.split();
        let (mut upstream_read, mut upstream_write) = upstream.split();

        let client_to_upstream = tokio::io::copy(&mut client_read, &mut upstream_write);
        let upstream_to_client = tokio::io::copy(&mut upstream_read, &mut client_write);

        tokio::select! {
            r = client_to_upstream => {
                if let Err(e) = r {
                    return Err(ProxyError::Io(e));
                }
            }
            r = upstream_to_client => {
                if let Err(e) = r {
                    return Err(ProxyError::Io(e));
                }
            }
        }

        Ok::<(), ProxyError>(())
    };

    tokio::time::timeout(BLIND_TUNNEL_TIMEOUT, relay)
        .await
        .unwrap_or_else(|_| {
            tracing::info!(
                host = %host,
                port = port,
                timeout_secs = BLIND_TUNNEL_TIMEOUT.as_secs(),
                "blind tunnel timed out"
            );
            Ok(())
        })
}

/// Build a "200 Connection Established" response for CONNECT requests.
#[must_use]
pub fn connection_established_response() -> Response<Full<bytes::Bytes>> {
    let mut resp = Response::new(Full::new(bytes::Bytes::new()));
    *resp.status_mut() = hyper::StatusCode::OK;
    resp
}

/// Build an error response for CONNECT request failures.
#[must_use]
pub fn connect_error_response(error: &ProxyError) -> Response<Full<bytes::Bytes>> {
    let status = match error.status_code() {
        429 => hyper::StatusCode::TOO_MANY_REQUESTS,
        403 => hyper::StatusCode::FORBIDDEN,
        400 => hyper::StatusCode::BAD_REQUEST,
        405 => hyper::StatusCode::METHOD_NOT_ALLOWED,
        502 => hyper::StatusCode::BAD_GATEWAY,
        _ => hyper::StatusCode::INTERNAL_SERVER_ERROR,
    };

    let body = serde_json::json!({
        "error": {
            "message": error.to_string(),
        }
    });
    let body_bytes = serde_json::to_vec(&body).unwrap_or_default();

    let mut resp = Response::new(Full::new(bytes::Bytes::from(body_bytes)));
    *resp.status_mut() = status;
    resp
}

/// Build a panic-free `rustls::ServerConfig` using an explicit crypto provider
/// (never panics even when both `ring` and `aws-lc-rs` features are unified in Cargo).
fn build_tls_server_config(
    site_cert: CertificateDer<'static>,
    site_key: PrivateKeyDer<'static>,
    host: &str,
) -> Result<rustls::ServerConfig, ProxyError> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to configure TLS protocol versions for {host}: {e}"),
        })?
        .with_no_client_auth()
        .with_single_cert(vec![site_cert], site_key)
        .map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to build TLS config for {host}: {e}"),
        })?;

    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls_config)
}

/// Perform MITM TLS interception for an LLM API host (resolving & validating DNS internally).
///
/// # Errors
///
/// Returns `ProxyError` if DNS validation, TLS handshake, or HTTP forwarding fails.
pub async fn mitm_intercept(
    client_stream: TcpStream,
    host: &str,
    port: u16,
    state: &ConnectState,
) -> Result<(), ProxyError> {
    let resolved =
        identify_host_with_config(host, &state.handler.proxy_config).ok_or_else(|| {
            ProxyError::InvalidPath {
                reason: format!("no provider found for intercepted host: {host}"),
            }
        })?;

    let validated_addrs = if let Some(override_addr) = state.upstream_addr_override {
        vec![override_addr]
    } else {
        resolve_with_policy(&resolved.normalized_host, port, resolved.allow_private_ip).await?
    };

    mitm_intercept_validated(client_stream, &resolved, port, &validated_addrs, state).await
}

/// Perform MITM TLS interception using pre-validated `SocketAddr`s (validated BEFORE
/// sending `200 Connection Established`), with HTTP/1.1 Keep-Alive and chunked
/// request body decoding.
///
/// # Errors
///
/// Returns `ProxyError` if TLS handshake, HTTP parsing, or I/O fails.
#[allow(clippy::too_many_lines)]
pub async fn mitm_intercept_validated(
    client_stream: TcpStream,
    resolved: &ResolvedHost,
    port: u16,
    validated_addrs: &[SocketAddr],
    state: &ConnectState,
) -> Result<(), ProxyError> {
    let host = &resolved.normalized_host;

    // Build a per-connection reqwest client pinned to ALL validated addresses via
    // `resolve_to_addrs` (fixes the `.resolve()` loop overwrite bug!).
    let timeout_secs = state.handler.proxy_config.upstream_timeout_secs;
    let mut pinned_builder = crate::handler::upstream_client_builder(timeout_secs)
        .resolve_to_addrs(host, validated_addrs);
    if let Some(ref extra_ca_pem) = state.upstream_extra_ca_pem {
        let cert =
            reqwest::Certificate::from_pem(extra_ca_pem).map_err(|e| ProxyError::CaGeneration {
                reason: format!("invalid upstream extra CA cert: {e}"),
            })?;
        pinned_builder = pinned_builder.add_root_certificate(cert);
    }

    let pinned_client = pinned_builder.build().map_err(|e| {
        tracing::debug!(error = %e, "failed to build pinned reqwest client");
        ProxyError::Upstream("failed to build HTTP client".to_string())
    })?;

    let pinned_handler = state.handler.with_client(pinned_client);

    // Get or generate a per-host site certificate (cached with 23h expiry).
    let (site_cert, site_key_bytes) = state.get_or_generate_site_cert(host)?;
    let site_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(site_key_bytes));
    let tls_config = build_tls_server_config(site_cert, site_key, host)?;
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    let mut tls_stream =
        tokio::time::timeout(MITM_READ_TIMEOUT, tls_acceptor.accept(client_stream))
            .await
            .map_err(|_| ProxyError::TunnelTimeout {
                seconds: MITM_READ_TIMEOUT.as_secs(),
            })?
            .map_err(|e| {
                tracing::debug!(host = %host, error = %e, "TLS handshake failed");
                ProxyError::Upstream("TLS handshake failed".to_string())
            })?;

    let idle_timeout = Duration::from_secs(state.handler.proxy_config.idle_timeout_secs.max(1));
    let max_body_size = state
        .handler
        .proxy_config
        .max_response_body_bytes
        .min(MAX_MITM_BODY_SIZE);

    // Persistent read buffer across HTTP/1.1 Keep-Alive requests on this TLS connection.
    let mut read_buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        let next_req =
            read_http_request_buffered(&mut tls_stream, &mut read_buf, idle_timeout, max_body_size)
                .await;

        let (method, path, query, headers, body, http_version) = match next_req {
            Ok(Some(parsed)) => parsed,
            Ok(None) => {
                // Clean EOF or keep-alive idle timeout.
                break;
            }
            Err(e) => {
                let err_resp = crate::handler::error_response(&e);
                let response_bytes = format_http_response_with_conn(
                    err_resp.status,
                    &err_resp.headers,
                    &err_resp.body,
                    false,
                );
                let _ = tls_stream.write_all(&response_bytes).await;
                let _ = tls_stream.flush().await;
                break;
            }
        };

        let keep_alive = should_keep_alive(&http_version, &headers);
        let content_length = Some(body.len() as u64);

        let proxy_req = crate::handler::ProxyRequest {
            method,
            path,
            query,
            headers,
            body,
            provider: resolved.provider,
            content_length,
            upstream_host: Some(host.clone()),
            upstream_port: Some(state.upstream_addr_override.map_or(port, |a| a.port())),
            upstream_scheme: state.upstream_scheme_override.clone(),
            budget_provider_override: Some(resolved.budget_provider),
            provider_name_override: Some(resolved.provider_name.clone()),
            api_format_override: Some(resolved.dialect.clone()),
        };

        match crate::handler::handle_request_stream(&pinned_handler, proxy_req).await {
            Ok(crate::handler::HandledResponse::Buffered(resp)) => {
                let response_bytes = format_http_response_with_conn(
                    resp.status,
                    &resp.headers,
                    &resp.body,
                    keep_alive,
                );
                tls_stream.write_all(&response_bytes).await.map_err(|e| {
                    tracing::debug!(error = %e, "failed to write TLS response");
                    ProxyError::Upstream("failed to write TLS response".to_string())
                })?;
                tls_stream.flush().await.map_err(|e| {
                    tracing::debug!(error = %e, "failed to flush TLS response");
                    ProxyError::Upstream("failed to flush TLS response".to_string())
                })?;
            }
            Ok(crate::handler::HandledResponse::Streaming(streaming)) => {
                streaming.stream_to(&mut tls_stream, keep_alive).await?;
            }
            Err(ref e) => {
                let err_resp = crate::handler::error_response(e);
                let response_bytes = format_http_response_with_conn(
                    err_resp.status,
                    &err_resp.headers,
                    &err_resp.body,
                    keep_alive,
                );
                tls_stream.write_all(&response_bytes).await.map_err(|e| {
                    tracing::debug!(error = %e, "failed to write TLS response");
                    ProxyError::Upstream("failed to write TLS response".to_string())
                })?;
                tls_stream.flush().await.map_err(|e| {
                    tracing::debug!(error = %e, "failed to flush TLS response");
                    ProxyError::Upstream("failed to flush TLS response".to_string())
                })?;
            }
        }

        if !keep_alive {
            break;
        }
    }

    let _ = tls_stream.shutdown().await;
    Ok(())
}

/// Determine whether an HTTP connection should be kept alive based on version and `Connection` header.
pub(crate) fn should_keep_alive(http_version: &str, headers: &[(String, String)]) -> bool {
    let conn_val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .map(|(_, v)| v.to_ascii_lowercase());

    if let Some(val) = conn_val {
        if val.split(',').any(|tok| tok.trim() == "close") {
            return false;
        }
        if val.split(',').any(|tok| tok.trim() == "keep-alive") {
            return true;
        }
    }

    // HTTP/1.1 defaults to keep-alive; HTTP/1.0 defaults to close.
    http_version != "HTTP/1.0"
}

/// Read and parse the next HTTP/1.1 request from `stream`, reusing any leftover bytes
/// in `buf` (for HTTP/1.1 Keep-Alive / pipelining).
///
/// Supports both `Content-Length` and `Transfer-Encoding: chunked` request bodies,
/// while rejecting CL-CL and CL-TE smuggling.
///
/// Returns:
/// - `Ok(Some(parsed))` for a complete request
/// - `Ok(None)` on clean EOF or idle timeout before any bytes of the next request arrived
/// - `Err(ProxyError)` on malformed framing, smuggling, or size-limit violations
#[allow(clippy::too_many_lines)]
pub(crate) async fn read_http_request_buffered<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    idle_timeout: Duration,
    max_body_size: usize,
) -> Result<Option<ParsedHttpRequest>, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut temp = [0u8; 4096];

    // Phase 1: Wait for the first byte (subject to keep-alive `idle_timeout`).
    if buf.is_empty() {
        let first_read = tokio::time::timeout(idle_timeout, stream.read(&mut temp)).await;
        match first_read {
            Ok(Ok(0)) | Err(_) => return Ok(None), // clean EOF or idle timeout
            Ok(Ok(n)) => buf.extend_from_slice(&temp[..n]),
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "failed to read from stream");
                return Ok(None);
            }
        }
    }

    // Phase 2: Read until header boundary `\r\n\r\n` (subject to `MITM_READ_TIMEOUT`).
    let header_end = tokio::time::timeout(MITM_READ_TIMEOUT, async {
        loop {
            if let Some(pos) = find_subsequence(buf, HEADER_BOUNDARY) {
                return Ok(pos + HEADER_BOUNDARY.len());
            }
            if buf.len() > MAX_HEADER_SIZE {
                return Err(ProxyError::PayloadTooLarge {
                    reason: format!(
                        "request headers exceed {MAX_HEADER_SIZE} bytes without boundary"
                    ),
                });
            }
            let n = stream.read(&mut temp).await.map_err(|e| {
                tracing::debug!(error = %e, "failed to read headers from stream");
                ProxyError::Upstream("failed to read headers from stream".to_string())
            })?;
            if n == 0 {
                return Err(ProxyError::InvalidPath {
                    reason: "connection closed before HTTP header boundary".to_owned(),
                });
            }
            buf.extend_from_slice(&temp[..n]);
        }
    })
    .await
    .map_err(|_| ProxyError::Upstream("MITM request header read timed out".to_string()))??;

    // Parse header section (headers must be valid ASCII/UTF-8).
    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ProxyError::InvalidPath {
            reason: "request headers are not valid UTF-8".to_owned(),
        })?
        .to_owned();

    // Check Transfer-Encoding and Content-Length (reject CL-CL and CL-TE smuggling!).
    let te_mode = parse_transfer_encoding_raw(&header_str)?;
    let content_length = parse_content_length_raw(&header_str)?;

    if te_mode != TransferEncodingMode::None && content_length.is_some() {
        return Err(ProxyError::ConflictingContentLength);
    }

    // Parse request line + headers.
    let (method, path, query, mut headers, http_version) = parse_http_headers_only(&header_str)?;

    // Consume header bytes from `buf`.
    buf.drain(..header_end);

    // Phase 3: Read body according to framing (Chunked vs Content-Length vs empty).
    let body = match te_mode {
        TransferEncodingMode::Chunked => {
            // Strip transfer-encoding from forwarded headers since we decode into a flat body.
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("transfer-encoding"));
            tokio::time::timeout(
                MITM_READ_TIMEOUT,
                read_chunked_body(stream, buf, max_body_size),
            )
            .await
            .map_err(|_| {
                ProxyError::Upstream("chunked request body read timed out".to_string())
            })??
        }
        TransferEncodingMode::None => match content_length {
            Some(cl) => {
                if cl > max_body_size {
                    return Err(ProxyError::PayloadTooLarge {
                        reason: format!(
                            "request body ({cl} bytes) exceeds limit ({max_body_size} bytes)"
                        ),
                    });
                }
                tokio::time::timeout(MITM_READ_TIMEOUT, async {
                    while buf.len() < cl {
                        let n = stream.read(&mut temp).await.map_err(|e| {
                            tracing::debug!(error = %e, "failed to read body from stream");
                            ProxyError::Upstream("failed to read body from stream".to_string())
                        })?;
                        if n == 0 {
                            return Err(ProxyError::InvalidPath {
                                reason: "connection closed before Content-Length body complete"
                                    .to_owned(),
                            });
                        }
                        buf.extend_from_slice(&temp[..n]);
                    }
                    Ok::<(), ProxyError>(())
                })
                .await
                .map_err(|_| ProxyError::Upstream("request body read timed out".to_string()))??;

                buf.drain(..cl).collect()
            }
            None => Vec::new(),
        },
    };

    Ok(Some((method, path, query, headers, body, http_version)))
}

/// Transfer-Encoding framing modes accepted on MITM/Gateway requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferEncodingMode {
    None,
    Chunked,
}

/// Inspect raw header lines for `Transfer-Encoding`.
///
/// Allows a single `Transfer-Encoding: chunked` header; rejects duplicate or
/// non-chunked transfer encodings (e.g. `gzip`, `identity`, `chunked, chunked`)
/// to prevent TE-TE smuggling.
fn parse_transfer_encoding_raw(headers: &str) -> Result<TransferEncodingMode, ProxyError> {
    let mut mode = TransferEncodingMode::None;

    for line in headers.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") {
            let val = line
                .split_once(':')
                .map_or("", |(_, v)| v.trim())
                .to_ascii_lowercase();
            if val == "chunked" && mode == TransferEncodingMode::None {
                mode = TransferEncodingMode::Chunked;
            } else {
                return Err(ProxyError::Upstream(format!(
                    "unsupported or duplicate Transfer-Encoding: {val}"
                )));
            }
        }
    }

    Ok(mode)
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body from `stream` + `buf`,
/// leaving any subsequent pipelined request bytes intact in `buf`.
async fn read_chunked_body<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_body_size: usize,
) -> Result<Vec<u8>, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut decoded = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        // Read until the chunk-size line CRLF.
        let crlf_pos = loop {
            if let Some(pos) = find_subsequence(buf, b"\r\n") {
                break pos;
            }
            if buf.len() > MAX_HEADER_SIZE {
                return Err(ProxyError::InvalidPath {
                    reason: "chunk size line too long".to_owned(),
                });
            }
            let n = stream
                .read(&mut temp)
                .await
                .map_err(|_| ProxyError::Upstream("failed to read chunk header".to_string()))?;
            if n == 0 {
                return Err(ProxyError::InvalidPath {
                    reason: "unexpected EOF reading chunked request".to_owned(),
                });
            }
            buf.extend_from_slice(&temp[..n]);
        };

        let size_line =
            std::str::from_utf8(&buf[..crlf_pos]).map_err(|_| ProxyError::InvalidPath {
                reason: "invalid UTF-8 in chunk size line".to_owned(),
            })?;
        // Strip optional chunk extensions (`;ext=val`).
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(hex_part, 16).map_err(|_| ProxyError::InvalidPath {
                reason: "invalid hex chunk size".to_owned(),
            })?;

        buf.drain(..crlf_pos + 2);

        if chunk_size == 0 {
            // Consume trailing headers until final CRLF.
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if let Some(end_trailers) = find_subsequence(buf, HEADER_BOUNDARY) {
                    buf.drain(..end_trailers + HEADER_BOUNDARY.len());
                    break;
                }
                if buf.len() > MAX_HEADER_SIZE {
                    return Err(ProxyError::PayloadTooLarge {
                        reason: "chunked trailer headers exceed limit".to_owned(),
                    });
                }
                let n = stream.read(&mut temp).await.map_err(|_| {
                    ProxyError::Upstream("failed to read chunked trailers".to_string())
                })?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&temp[..n]);
            }
            return Ok(decoded);
        }

        if decoded.len().saturating_add(chunk_size) > max_body_size {
            return Err(ProxyError::PayloadTooLarge {
                reason: format!("chunked request body exceeds limit ({max_body_size} bytes)"),
            });
        }

        // Read `chunk_size` payload bytes + trailing `\r\n`.
        let needed = chunk_size + 2;
        while buf.len() < needed {
            let n = stream
                .read(&mut temp)
                .await
                .map_err(|_| ProxyError::Upstream("failed to read chunk data".to_string()))?;
            if n == 0 {
                return Err(ProxyError::InvalidPath {
                    reason: "unexpected EOF inside chunk payload".to_owned(),
                });
            }
            buf.extend_from_slice(&temp[..n]);
        }

        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(ProxyError::InvalidPath {
                reason: "missing CRLF after chunk payload".to_owned(),
            });
        }

        decoded.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }
}

/// Read a complete HTTP request from a MITM-intercepted TCP stream.
///
/// # Errors
///
/// Returns `ProxyError` if the read times out, exceeds limits,
/// or encounters malformed framing.
pub async fn read_mitm_request(stream: &mut TcpStream) -> Result<Vec<u8>, ProxyError> {
    let mut buf = Vec::new();
    let parsed =
        read_http_request_buffered(stream, &mut buf, MITM_READ_TIMEOUT, MAX_MITM_BODY_SIZE).await?;
    let Some((method, path, query, headers, body, version)) = parsed else {
        return Err(ProxyError::Upstream(
            "connection closed before any data received".to_string(),
        ));
    };

    let target = query.map_or_else(|| path.clone(), |q| format!("{path}?{q}"));
    let mut out = format!("{method} {target} {version}\r\n");
    for (k, v) in headers {
        let _ = write!(out, "{k}: {v}\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

/// Parse only the HTTP request line and headers (no body UTF-8 assumption so binary
/// request bodies are preserved losslessly!).
pub(crate) fn parse_http_headers_only(
    header_section: &str,
) -> Result<ParsedHttpHeaders, ProxyError> {
    let trimmed = header_section
        .strip_suffix("\r\n\r\n")
        .unwrap_or(header_section);
    let mut lines = trimmed.lines();

    let request_line = lines.next().ok_or_else(|| ProxyError::InvalidPath {
        reason: "empty request".to_owned(),
    })?;

    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(ProxyError::InvalidPath {
            reason: format!("malformed request line: {request_line}"),
        });
    }

    let method = parts[0].to_owned();
    let raw_target = parts[1];
    let version = parts.get(2).copied().unwrap_or("HTTP/1.1").to_owned();

    let (path, query) = if let Some((p, q)) = raw_target.split_once('?') {
        (p.to_owned(), Some(q.to_owned()))
    } else {
        (raw_target.to_owned(), None)
    };

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }

    Ok((method, path, query, headers, version))
}

#[cfg(test)]
type LegacyParsedRequest = (
    String,
    String,
    Option<String>,
    Vec<(String, String)>,
    Vec<u8>,
);

/// Parse a raw HTTP request into components (test/helper convenience).
#[cfg(test)]
fn parse_http_request(data: &[u8]) -> Result<LegacyParsedRequest, ProxyError> {
    let boundary = find_subsequence(data, HEADER_BOUNDARY);
    let (header_bytes, body_bytes) = boundary.map_or_else(
        || (data, &[][..]),
        |pos| (&data[..pos], &data[pos + HEADER_BOUNDARY.len()..]),
    );
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| ProxyError::InvalidPath {
        reason: "request headers are not valid UTF-8".to_owned(),
    })?;
    let (method, path, query, headers, _) = parse_http_headers_only(header_str)?;
    Ok((method, path, query, headers, body_bytes.to_vec()))
}

/// Format an HTTP response as raw bytes.
///
/// Strips any upstream `content-length` or `transfer-encoding` header before
/// emitting the single authoritative `content-length: {body.len()}` header,
/// and uses standard HTTP reason phrases for all status codes.
#[must_use]
pub fn format_http_response(status: u16, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    format_http_response_inner(status, headers, body, None)
}

/// Format an HTTP response with an explicit `Connection` header (`keep-alive` or `close`).
pub(crate) fn format_http_response_with_conn(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    keep_alive: bool,
) -> Vec<u8> {
    format_http_response_inner(status, headers, body, Some(keep_alive))
}

fn format_http_response_inner(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    keep_alive: Option<bool>,
) -> Vec<u8> {
    let mut bytes = format_response_head(status, headers, body.len(), keep_alive);
    bytes.extend_from_slice(body);
    bytes
}

/// Serialize headers using the GET representation length, including for HEAD.
pub(crate) fn format_response_head(
    status: u16,
    headers: &[(String, String)],
    length: usize,
    keep_alive: Option<bool>,
) -> Vec<u8> {
    let status_text = hyper::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Unknown");

    let mut response = format!("HTTP/1.1 {status} {status_text}\r\n");
    for (name, value) in headers {
        // Strip duplicate content-length, transfer-encoding, and connection headers
        // so we emit exactly one authoritative value.
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || (keep_alive.is_some() && name.eq_ignore_ascii_case("connection"))
        {
            continue;
        }
        // Sanitize header values: strip CR and LF to prevent header injection.
        let safe_name: String = name.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let safe_value: String = value.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let _ = write!(response, "{safe_name}: {safe_value}\r\n");
    }
    if let Some(ka) = keep_alive {
        let conn_val = if ka { "keep-alive" } else { "close" };
        let _ = write!(response, "connection: {conn_val}\r\n");
    }
    let _ = write!(response, "content-length: {length}\r\n\r\n");
    response.into_bytes()
}

/// Format HTTP/1.1 response status line and headers for a `Transfer-Encoding: chunked`
/// streaming response (no `Content-Length` header).
pub(crate) fn format_chunked_response_headers(
    status: u16,
    headers: &[(String, String)],
    keep_alive: bool,
) -> Vec<u8> {
    let status_text = hyper::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Unknown");

    let mut response = format!("HTTP/1.1 {status} {status_text}\r\n");
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        let safe_name: String = name.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let safe_value: String = value.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let _ = write!(response, "{safe_name}: {safe_value}\r\n");
    }
    let conn_val = if keep_alive { "keep-alive" } else { "close" };
    let _ = write!(response, "connection: {conn_val}\r\n");
    response.push_str("transfer-encoding: chunked\r\n\r\n");
    response.into_bytes()
}

/// Find a subsequence within a byte slice.
pub(crate) fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Check if headers contain any `Transfer-Encoding` header.
#[cfg(test)]
fn has_transfer_encoding(headers: &str) -> bool {
    headers
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("transfer-encoding:"))
}

/// Parse the `Content-Length` header value from a raw header string (rejects CL-CL desync).
fn parse_content_length_raw(headers: &str) -> Result<Option<usize>, ProxyError> {
    let mut found_value: Option<usize> = None;

    for line in headers.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-length:") {
            let Some(value_str) = line.split_once(':').map(|(_, v)| v.trim()) else {
                continue;
            };
            let parsed = value_str
                .parse::<usize>()
                .map_err(|_| ProxyError::InvalidPath {
                    reason: "invalid Content-Length header".to_owned(),
                })?;

            match found_value {
                Some(existing) if existing != parsed => {
                    return Err(ProxyError::ConflictingContentLength);
                }
                Some(_) => {}
                None => found_value = Some(parsed),
            }
        }
    }

    Ok(found_value)
}

/// Parse and validate the `Content-Length` header from a list of headers.
///
/// # Errors
///
/// Returns `ProxyError::ConflictingContentLength` on CL-CL mismatch or
/// `ProxyError::InvalidPath` if a value is non-numeric.
pub fn parse_content_length(headers: &[(String, String)]) -> Result<Option<u64>, ProxyError> {
    let mut found_value: Option<u64> = None;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<u64>()
                .map_err(|_| ProxyError::InvalidPath {
                    reason: "invalid Content-Length value".to_owned(),
                })?;

            match found_value {
                Some(existing) if existing != parsed => {
                    return Err(ProxyError::ConflictingContentLength);
                }
                Some(_) => {}
                None => found_value = Some(parsed),
            }
        }
    }

    Ok(found_value)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_connect_authority_valid_and_ipv6() {
        assert_eq!(
            parse_connect_authority("api.openai.com:443").unwrap(),
            ("api.openai.com".to_owned(), 443)
        );
        assert_eq!(
            parse_connect_authority("[::1]:8443").unwrap(),
            ("::1".to_owned(), 8443)
        );
        assert!(parse_connect_authority("api.openai.com").is_err());
        assert!(parse_connect_authority("api.openai.com:abc").is_err());
        assert!(parse_connect_authority(":443").is_err());
        assert!(parse_connect_authority("api.openai.com:0").is_err());
    }

    #[test]
    fn test_determine_action_normalizes_and_checks_blind_ports() {
        let cfg = sanctum_types::config::ProxyConfig::default();

        // Uppercase & trailing dot MUST intercept, never fall through to BlindTunnel!
        let a1 = determine_action_with_config("API.OPENAI.COM", 443, &cfg).unwrap();
        assert!(a1.is_intercept());
        assert_eq!(a1.host(), "api.openai.com");

        let a2 = determine_action_with_config("api.anthropic.com.", 443, &cfg).unwrap();
        assert!(a2.is_intercept());

        // Non-LLM host on allowed port 443 -> BlindTunnel.
        let b1 = determine_action_with_config("github.com", 443, &cfg).unwrap();
        assert!(!b1.is_intercept());

        // Non-LLM host on disallowed port (e.g., 22 SSH or 6379 Redis) -> REJECTED!
        let b2 = determine_action_with_config("github.com", 22, &cfg);
        assert!(matches!(b2.unwrap_err(), ProxyError::SsrfBlocked { .. }));
    }

    #[test]
    fn test_ssrf_ipv4_new_blocks() {
        // Multicast 224.0.0.0/4
        assert!(is_private_ipv4(&Ipv4Addr::new(224, 0, 0, 1)));
        assert!(is_private_ipv4(&Ipv4Addr::new(239, 255, 255, 250)));
        // 6to4 relay anycast 192.88.99.0/24
        assert!(is_private_ipv4(&Ipv4Addr::new(192, 88, 99, 1)));
        assert!(!is_private_ipv4(&Ipv4Addr::new(192, 88, 98, 1)));
        // Existing private ranges
        assert!(is_private_ipv4(&Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_ipv4(&Ipv4Addr::new(169, 254, 169, 254)));
        assert!(is_private_ipv4(&Ipv4Addr::new(172, 16, 0, 1)));
        assert!(!is_private_ipv4(&Ipv4Addr::new(172, 32, 0, 1)));
        assert!(is_private_ipv4(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_ipv4(&Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_private_ipv4(&Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_ipv4(&Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn test_ssrf_ipv6_new_blocks() {
        // NAT64 64:ff9b::/96
        assert!(is_private_ipv6(&Ipv6Addr::new(
            0x0064, 0xFF9B, 0, 0, 0, 0, 0x7F00, 0x0001
        )));
        assert!(is_private_ipv6(&Ipv6Addr::new(
            0x0064, 0xFF9B, 0, 0, 0, 0, 0x0808, 0x0808
        )));
        // NAT64 local-use 64:ff9b:1::/48
        assert!(is_private_ipv6(&Ipv6Addr::new(
            0x0064, 0xFF9B, 0x0001, 0, 0, 0, 0, 1
        )));
        // ::ffff:0:0/96 (blocked unconditionally)
        assert!(is_private_ipv6(&Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001
        )));
        assert!(is_private_ipv6(&Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xFFFF, 0x0808, 0x0808
        )));
        // fec0::/10 deprecated site-local
        assert!(is_private_ipv6(&Ipv6Addr::new(0xFEC0, 0, 0, 0, 0, 0, 0, 1)));
        // 100::/64 discard-only
        assert!(is_private_ipv6(&Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 1)));
        // 2001:2::/48 benchmarking
        assert!(is_private_ipv6(&Ipv6Addr::new(
            0x2001, 0x0002, 0, 0, 0, 0, 0, 1
        )));
        // Public Google IPv6 still allowed
        assert!(!is_private_ipv6(&Ipv6Addr::new(
            0x2607, 0xF8B0, 0x4004, 0x0800, 0, 0, 0, 0x200E
        )));
    }

    #[test]
    fn test_format_http_response_deduplicates_content_length_and_sets_reason_phrases() {
        let headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("Content-Length".to_owned(), "9999".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ];
        let body = b"{}";
        let response = format_http_response(401, &headers, body);
        let response_str = String::from_utf8(response).unwrap();
        assert!(
            response_str.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "got: {response_str}"
        );
        assert_eq!(
            response_str
                .to_ascii_lowercase()
                .matches("content-length:")
                .count(),
            1,
            "must emit exactly one Content-Length header"
        );
        assert!(response_str.contains("content-length: 2\r\n"));
        assert!(!response_str
            .to_ascii_lowercase()
            .contains("transfer-encoding:"));

        let resp_404 = String::from_utf8(format_http_response(404, &[], b"nope")).unwrap();
        assert!(resp_404.starts_with("HTTP/1.1 404 Not Found\r\n"));
        let resp_503 = String::from_utf8(format_http_response(503, &[], b"busy")).unwrap();
        assert!(resp_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
    }

    #[test]
    fn test_format_http_response_strips_header_injection() {
        let headers = vec![("x-test".to_owned(), "value\r\nX-Evil: injected".to_owned())];
        let response = format_http_response(200, &headers, b"ok");
        let response_str = String::from_utf8(response).unwrap();
        assert_eq!(response_str.matches("\r\n").count(), 4);
        assert!(response_str.contains("x-test: valueX-Evil: injected\r\n"));
    }

    #[tokio::test]
    async fn test_chunked_request_body_decoded_and_keep_alive_pipelining() {
        let raw = concat!(
            "POST /v1/chat/completions HTTP/1.1\r\n",
            "Host: api.openai.com\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "5\r\nhello\r\n",
            "6\r\n world\r\n",
            "0\r\n\r\n",
            "GET /v1/models HTTP/1.1\r\n",
            "Host: api.openai.com\r\n",
            "Connection: close\r\n",
            "\r\n"
        );

        let mut cursor = std::io::Cursor::new(raw.as_bytes());
        let mut buf = Vec::new();

        let (m1, p1, _, h1, b1, v1) = read_http_request_buffered(
            &mut cursor,
            &mut buf,
            Duration::from_secs(5),
            MAX_MITM_BODY_SIZE,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(m1, "POST");
        assert_eq!(p1, "/v1/chat/completions");
        assert_eq!(b1, b"hello world");
        assert!(should_keep_alive(&v1, &h1));
        assert!(
            !h1.iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding")),
            "transfer-encoding must be stripped after decoding"
        );

        let (m2, p2, _, h2, b2, v2) = read_http_request_buffered(
            &mut cursor,
            &mut buf,
            Duration::from_secs(5),
            MAX_MITM_BODY_SIZE,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(m2, "GET");
        assert_eq!(p2, "/v1/models");
        assert!(b2.is_empty());
        assert!(!should_keep_alive(&v2, &h2));
    }

    #[tokio::test]
    async fn test_cl_te_smuggling_rejected() {
        let raw = concat!(
            "POST /v1/chat/completions HTTP/1.1\r\n",
            "Host: api.openai.com\r\n",
            "Content-Length: 5\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "0\r\n\r\n"
        );
        let mut cursor = std::io::Cursor::new(raw.as_bytes());
        let mut buf = Vec::new();
        let err = read_http_request_buffered(
            &mut cursor,
            &mut buf,
            Duration::from_secs(5),
            MAX_MITM_BODY_SIZE,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProxyError::ConflictingContentLength));
    }

    #[test]
    fn test_connect_state_cert_caching_and_expiry_eviction() {
        let ca = crate::ca::generate_ca(365).expect("CA generation");
        let client = crate::handler::build_shared_client().expect("build client");
        let config = sanctum_types::config::BudgetConfig::default();
        let proxy_config = sanctum_types::config::ProxyConfig::default();
        let tracker = sanctum_budget::BudgetTracker::new(&config);
        let handler = HandlerState::new(client, tracker, config, proxy_config);
        let state = ConnectState::new(handler, ca);

        let (cert1, _) = state.get_or_generate_site_cert("API.OPENAI.COM.").unwrap();
        let (cert2, _) = state.get_or_generate_site_cert("api.openai.com").unwrap();
        assert_eq!(cert1.as_ref(), cert2.as_ref());
        assert_eq!(state.cert_cache.len(), 1);

        // Force expiration and verify it regenerates a brand-new cert.
        if let Some(mut entry) = state.cert_cache.get_mut("api.openai.com") {
            entry.expires_at = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        }
        let (cert3, _) = state.get_or_generate_site_cert("api.openai.com").unwrap();
        assert_ne!(
            cert1.as_ref(),
            cert3.as_ref(),
            "expired cached cert MUST be evicted and regenerated"
        );
    }

    #[test]
    fn test_parse_http_request_and_cl_desync() {
        let raw = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\n\r\n{\"model\":\"gpt-4o\"}";
        let (method, path, query, headers, body) = parse_http_request(raw).unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, "/v1/chat/completions");
        assert!(query.is_none());
        assert_eq!(headers.len(), 2);
        assert_eq!(body, br#"{"model":"gpt-4o"}"#);

        assert!(has_transfer_encoding(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        ));
        assert!(!has_transfer_encoding(
            "POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\n"
        ));

        let conflict = vec![
            ("content-length".to_owned(), "50".to_owned()),
            ("Content-Length".to_owned(), "51".to_owned()),
        ];
        assert!(matches!(
            parse_content_length(&conflict).unwrap_err(),
            ProxyError::ConflictingContentLength
        ));
    }

    #[test]
    fn test_determine_action_basic() {
        assert!(determine_action("api.openai.com", 443).is_intercept());
        assert!(determine_action("API.ANTHROPIC.COM.", 443).is_intercept());
        assert!(!determine_action("github.com", 443).is_intercept());
    }

    #[tokio::test]
    async fn test_resolve_and_validate_rejects_loopback_and_localhost() {
        assert!(matches!(
            resolve_and_validate("127.0.0.1", 80).await.unwrap_err(),
            ProxyError::SsrfBlocked { .. }
        ));
        assert!(matches!(
            resolve_and_validate("localhost", 80).await.unwrap_err(),
            ProxyError::SsrfBlocked { .. }
        ));
        assert!(matches!(
            resolve_and_validate("this-host-definitely-does-not-exist.invalid", 80)
                .await
                .unwrap_err(),
            ProxyError::DnsResolutionFailed { .. }
        ));
    }
}

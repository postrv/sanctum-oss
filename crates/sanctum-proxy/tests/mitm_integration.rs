//! End-to-end loopback integration tests for `sanctum-proxy`.
//!
//! Covers:
//! 1. Real HTTPS `CONNECT` TLS MITM handshake with a persisted+reloaded Sanctum CA
//!    (including X.509 Name Constraints validation, hostname normalization
//!    `API.OPENAI.COM.:443`, HTTP/1.1 Keep-Alive across multiple requests,
//!    chunked `Transfer-Encoding` request decoding, outbound credential redaction,
//!    `stream_options.include_usage` injection, SSE split-credential redaction,
//!    exact budget accounting, zero `PendingCostGuard` leak, and 429 enforcement).
//! 2. `CONNECT` SSRF and blind-tunnel port restrictions rejected BEFORE
//!    `200 Connection Established`.
//! 3. Direct HTTP Gateway mode (`ProxyMode::Both` / `ProxyMode::Gateway`) with
//!    `/health`, direct OpenAI/Gemini routing, and Gemini URL-path model allowlist.
//! 4. Shared daemon IPC budget sync (`CheckBudget` / `RecordUsage` over a local
//!    Unix socket with `auth_token`) + seamless offline fallback with atomic local
//!    state persistence.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::pki_types::ServerName;
use sanctum_budget::{BudgetTracker, Provider as BudgetProvider};
use sanctum_proxy::ca;
use sanctum_proxy::{ConnectState, HandlerState, ProxyServer};
use sanctum_types::config::{
    BudgetAmount, BudgetConfig, ProviderBudgetConfig, ProxyConfig, ProxyMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Recorded request received by our local mock upstream LLM server.
#[derive(Debug, Clone)]
struct RecordedUpstreamReq {
    path: String,
    body: String,
}

/// Read one raw HTTP/1.1 response from an async stream and return `(status_line, headers_raw, body_bytes)`.
async fn read_http_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await.expect("read response header");
        assert!(n > 0, "unexpected EOF reading response header");
        buf.extend_from_slice(&tmp[..n]);
    };

    let headers_raw = String::from_utf8(buf[..header_end].to_vec()).expect("UTF-8 headers");
    let status_line = headers_raw.lines().next().unwrap_or("").to_owned();

    let is_chunked = headers_raw.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    if is_chunked {
        let mut raw = buf[header_end..].to_vec();
        let mut decoded = Vec::new();
        loop {
            let crlf = loop {
                if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                let n = stream.read(&mut tmp).await.expect("read chunk size");
                assert!(n > 0, "unexpected EOF reading chunk size");
                raw.extend_from_slice(&tmp[..n]);
            };
            let size_str = std::str::from_utf8(&raw[..crlf])
                .expect("UTF-8 chunk size")
                .trim();
            let chunk_len = usize::from_str_radix(size_str, 16).expect("hex chunk size");
            raw.drain(..crlf + 2);
            if chunk_len == 0 {
                // Consume terminating CRLF
                while raw.len() < 2 {
                    let n = stream.read(&mut tmp).await.expect("read chunk end");
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                break;
            }
            while raw.len() < chunk_len + 2 {
                let n = stream.read(&mut tmp).await.expect("read chunk payload");
                assert!(n > 0, "unexpected EOF reading chunk payload");
                raw.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&raw[..chunk_len]);
            raw.drain(..chunk_len + 2);
        }
        return (status_line, headers_raw, decoded);
    }

    let content_length = headers_raw
        .lines()
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            if lower.starts_with("content-length:") {
                l.split_once(':')?.1.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.expect("read response body");
        assert!(n > 0, "unexpected EOF reading response body");
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    (status_line, headers_raw, body)
}

/// Spawn a local mock upstream LLM HTTP server on `127.0.0.1:0` that records requests
/// and responds with either `OpenAI` JSON or `OpenAI` SSE (with a secret split across 3 chunks!).
async fn spawn_mock_llm_server() -> (
    SocketAddr,
    Arc<Mutex<Vec<RecordedUpstreamReq>>>,
    Arc<AtomicUsize>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().expect("mock local_addr");
    let recorded: Arc<Mutex<Vec<RecordedUpstreamReq>>> = Arc::new(Mutex::new(Vec::new()));
    let hit_count = Arc::new(AtomicUsize::new(0));

    let rec_clone = Arc::clone(&recorded);
    let hits_clone = Arc::clone(&hit_count);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&rec_clone);
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };

                let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let req_line = header_str.lines().next().unwrap_or("");
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let cl = header_str
                    .lines()
                    .find_map(|l| {
                        if l.to_ascii_lowercase().starts_with("content-length:") {
                            l.split_once(':')?.1.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);

                let mut body = buf[header_end..].to_vec();
                while body.len() < cl {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(cl);
                let body_str = String::from_utf8_lossy(&body).to_string();

                hits.fetch_add(1, Ordering::SeqCst);
                rec.lock().unwrap().push(RecordedUpstreamReq {
                    path: path.clone(),
                    body: body_str.clone(),
                });

                let is_stream =
                    body_str.contains("\"stream\":true") || body_str.contains("\"stream\": true");

                let response = if is_stream {
                    // Return an SSE stream with an API key split across 3 delta chunks + final usage!
                    let sse_body = concat!(
                        "data: {\"id\":\"chatcmpl-stream\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Leak sk-pr\"}}],\"usage\":null}\n\n",
                        "data: {\"id\":\"chatcmpl-stream\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"oj-abcdef1234567890\"}}],\"usage\":null}\n\n",
                        "data: {\"id\":\"chatcmpl-stream\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"abcdef1234567890ab end\"}}],\"usage\":null}\n\n",
                        "data: {\"id\":\"chatcmpl-stream\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":0}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
                        sse_body.len()
                    )
                } else {
                    // Standard OpenAI JSON response costing 250 cents (1M input tokens of gpt-4o)
                    // plus a duplicate/stale Content-Length header case handled by proxy.
                    let json_body = r#"{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1000000,"completion_tokens":0,"total_tokens":1000000}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                        json_body.len()
                    )
                };

                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    (addr, recorded, hit_count)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn end_to_end_transparent_tls_mitm_keepalive_chunked_sse_and_budget() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("ca.pem");
    let key_path = dir.path().join("ca.key");

    // 1. Generate CA, write to disk (0o600 + O_NOFOLLOW), and reload (preserving exact DER).
    let original_ca = ca::generate_ca(365).expect("generate CA");
    ca::write_ca_files(&original_ca, &cert_path, &key_path).expect("write CA");
    let loaded_ca = ca::load_ca(&cert_path, &key_path).expect("load CA");
    assert_eq!(original_ca.cert_der.as_ref(), loaded_ca.cert_der.as_ref());

    // 2. Start local mock upstream server.
    let (mock_addr, recorded, upstream_hits) = spawn_mock_llm_server().await;

    // 3. Start ProxyServer with $5.00 (500c) session limit so 2 calls of 250c succeed, 3rd blocks (429)!
    let budget_config = BudgetConfig {
        default_session: Some(BudgetAmount { cents: 500 }),
        default_daily: Some(BudgetAmount { cents: 10_000 }),
        alert_at_percent: 75,
        ..BudgetConfig::default()
    };
    let proxy_config = ProxyConfig {
        enabled: true,
        mode: ProxyMode::Both,
        idle_timeout_secs: 10,
        ..ProxyConfig::default()
    };
    let tracker = BudgetTracker::new(&budget_config);
    let client = sanctum_proxy::handler::build_shared_client().expect("client");
    let handler_state =
        HandlerState::new(client, tracker, budget_config.clone(), proxy_config.clone());
    let mut connect_state = ConnectState::new(handler_state.clone(), loaded_ca.clone());
    connect_state.upstream_addr_override = Some(mock_addr);
    connect_state.upstream_scheme_override = Some("http".to_owned());

    let server = ProxyServer::bind(
        "127.0.0.1:0",
        BudgetTracker::new(&budget_config),
        budget_config,
        proxy_config,
    )
    .await
    .expect("bind proxy")
    .with_connect_state(connect_state);
    let proxy_addr = server.local_addr().expect("proxy addr");
    let shared_state = server.state().clone();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 4. Connect to proxy and issue CONNECT with UPPERCASE + trailing dot (must still MITM!).
    let mut tcp = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    tcp.write_all(b"CONNECT API.OPENAI.COM.:443 HTTP/1.1\r\nHost: API.OPENAI.COM.:443\r\n\r\n")
        .await
        .expect("send CONNECT");
    tcp.flush().await.expect("flush CONNECT");

    let mut connect_resp = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = tcp.read(&mut tmp).await.expect("read CONNECT response");
        assert!(n > 0, "unexpected EOF on CONNECT");
        connect_resp.extend_from_slice(&tmp[..n]);
        if connect_resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let connect_str = String::from_utf8(connect_resp).expect("UTF-8 CONNECT response");
    assert!(
        connect_str.starts_with("HTTP/1.1 200 Connection Established"),
        "expected 200 Connection Established, got: {connect_str}"
    );

    // 5. Perform REAL TLS client handshake trusting ONLY Sanctum's loaded CA certificate!
    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(loaded_ca.cert_der.clone())
        .expect("add Sanctum CA to client trust store");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_client_cfg));
    let server_name = ServerName::try_from("api.openai.com").expect("server name");

    let mut tls_stream = connector
        .connect(server_name, tcp)
        .await
        .expect("REAL TLS MITM handshake with Name-Constrained CA must succeed!");

    // 6. Request #1 over TLS MITM (Keep-Alive): prompt contains an OpenAI API key that must be redacted.
    let req1_body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"My secret is sk-proj-abcdefghijklmnopqrstuvwxyz1234567890abcd"}]}"#;
    let req1 = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{req1_body}",
        req1_body.len()
    );
    tls_stream
        .write_all(req1.as_bytes())
        .await
        .expect("write req1");
    tls_stream.flush().await.expect("flush req1");

    let (status1, headers1, body1) = read_http_response(&mut tls_stream).await;
    assert!(
        status1.starts_with("HTTP/1.1 200 OK"),
        "req1 status: {status1}"
    );
    assert_eq!(
        headers1
            .to_ascii_lowercase()
            .matches("content-length:")
            .count(),
        1,
        "response must have exactly one Content-Length header"
    );
    assert!(String::from_utf8_lossy(&body1).contains("chatcmpl-1"));

    // Verify outbound secret was redacted before reaching upstream!
    {
        let recs = recorded.lock().unwrap().clone();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].path, "/v1/chat/completions");
        let upstream_json: serde_json::Value = serde_json::from_str(&recs[0].body).unwrap();
        assert_eq!(upstream_json["max_completion_tokens"], 16_384);
        assert!(
            !recs[0].body.contains("sk-proj-abcdefghijklmnopqrstuvwxyz"),
            "outbound credential must be redacted before upstream: {}",
            recs[0].body
        );
        assert!(recs[0].body.contains("[REDACTED:"));
    }

    // Verify spend = 250c AND pending_cost == 0 (NO PendingCostGuard leak!).
    assert_eq!(shared_state.pending_cost_for(BudgetProvider::OpenAI), 0);
    assert_eq!(shared_state.pending_cost.load(Ordering::SeqCst), 0);
    assert_eq!(
        shared_state
            .budget_tracker
            .lock()
            .unwrap()
            .status(BudgetProvider::OpenAI)
            .session_spent_cents,
        250
    );

    // 7. Request #2 on the SAME Keep-Alive TLS stream using `Transfer-Encoding: chunked` + `"stream": true`!
    let req2_body =
        r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let chunk1 = &req2_body[..25];
    let chunk2 = &req2_body[25..];
    let req2 = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk1.len(),
        chunk1,
        chunk2.len(),
        chunk2
    );
    tls_stream
        .write_all(req2.as_bytes())
        .await
        .expect("write req2");
    tls_stream.flush().await.expect("flush req2");

    let (status2, _headers2, body2) = read_http_response(&mut tls_stream).await;
    assert!(
        status2.starts_with("HTTP/1.1 200 OK"),
        "req2 status: {status2}"
    );
    let body2_str = String::from_utf8(body2).expect("UTF-8 SSE");

    // Verify proxy injected `stream_options.include_usage: true` on upstream request #2!
    {
        let recs = recorded.lock().unwrap().clone();
        assert_eq!(recs.len(), 2);
        let parsed: serde_json::Value = serde_json::from_str(&recs[1].body).expect("JSON req2");
        assert_eq!(parsed["stream_options"]["include_usage"], true);
    }

    // Verify split credential across 3 SSE chunks was caught and redacted!
    assert!(
        !body2_str.contains("abcdef1234567890"),
        "split SSE secret must be redacted: {body2_str}"
    );
    assert!(
        body2_str.contains("[REDACTED:"),
        "SSE body must contain redaction placeholder: {body2_str}"
    );

    // Total spend is now 500c (250 + 250 == $5.00 limit), pending_cost MUST STILL BE 0!
    assert_eq!(shared_state.pending_cost_for(BudgetProvider::OpenAI), 0);
    assert_eq!(
        shared_state
            .budget_tracker
            .lock()
            .unwrap()
            .status(BudgetProvider::OpenAI)
            .session_spent_cents,
        500
    );

    // 8. Request #3 on the SAME Keep-Alive TLS stream: MUST be blocked with HTTP 429!
    let req3_body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"blocked"}]}"#;
    let req3 = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req3_body}",
        req3_body.len()
    );
    tls_stream
        .write_all(req3.as_bytes())
        .await
        .expect("write req3");
    tls_stream.flush().await.expect("flush req3");

    let (status3, _headers3, body3) = read_http_response(&mut tls_stream).await;
    assert!(
        status3.starts_with("HTTP/1.1 429 Too Many Requests"),
        "expected 429 when budget exceeded, got: {status3}"
    );
    assert!(String::from_utf8_lossy(&body3).contains("budget_exceeded"));
    // Upstream must NOT have received request #3!
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);
    assert_eq!(shared_state.pending_cost_for(BudgetProvider::OpenAI), 0);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

#[tokio::test]
async fn connect_ssrf_and_disallowed_blind_ports_rejected_before_200() {
    let ca_id = ca::generate_ca(365).expect("CA");
    let budget_cfg = BudgetConfig::default();
    let proxy_cfg = ProxyConfig {
        enabled: true,
        mode: ProxyMode::Mitm,
        allow_blind_tunnel_ports: vec![443],
        ..ProxyConfig::default()
    };

    let server = ProxyServer::bind_with_ca(
        "127.0.0.1:0",
        BudgetTracker::new(&budget_cfg),
        budget_cfg,
        proxy_cfg,
        ca_id,
    )
    .await
    .expect("bind");
    let addr = server.local_addr().expect("addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // Case 1: SSRF to loopback 127.0.0.1:443 MUST return 403 Forbidden (NOT 200!).
    let mut s1 = TcpStream::connect(addr).await.expect("connect");
    s1.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
        .await
        .expect("write");
    let (status1, _, _) = read_http_response(&mut s1).await;
    assert!(
        status1.starts_with("HTTP/1.1 403 Forbidden"),
        "SSRF CONNECT must return 403 before 200, got: {status1}"
    );

    // Case 2: Non-LLM blind tunnel to port 22 (SSH) MUST return 403 Forbidden!
    let mut s2 = TcpStream::connect(addr).await.expect("connect");
    s2.write_all(b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n")
        .await
        .expect("write");
    let (status2, _, _) = read_http_response(&mut s2).await;
    assert!(
        status2.starts_with("HTTP/1.1 403 Forbidden"),
        "disallowed blind tunnel port must return 403 before 200, got: {status2}"
    );

    let _ = shutdown_tx.send(());
    let _ = task.await;
}

#[tokio::test]
async fn direct_http_gateway_mode_and_gemini_path_model_allowlist() {
    let (mock_addr, _recorded, upstream_hits) = spawn_mock_llm_server().await;
    let ca_id = ca::generate_ca(365).expect("CA");

    let mut providers = HashMap::new();
    providers.insert(
        "google".to_owned(),
        ProviderBudgetConfig {
            allowed_models: Some(vec!["gemini-2.5-flash*".to_owned()]),
            ..ProviderBudgetConfig::default()
        },
    );
    let budget_cfg = BudgetConfig {
        providers,
        ..BudgetConfig::default()
    };
    let proxy_cfg = ProxyConfig {
        enabled: true,
        mode: ProxyMode::Gateway,
        ..ProxyConfig::default()
    };

    let client = sanctum_proxy::handler::build_shared_client().expect("client");
    let handler_state = HandlerState::new(
        client,
        BudgetTracker::new(&budget_cfg),
        budget_cfg.clone(),
        proxy_cfg.clone(),
    );
    let mut cs = ConnectState::new(handler_state, ca_id);
    cs.upstream_addr_override = Some(mock_addr);
    cs.upstream_scheme_override = Some("http".to_owned());

    let server = ProxyServer::bind(
        "127.0.0.1:0",
        BudgetTracker::new(&budget_cfg),
        budget_cfg,
        proxy_cfg,
    )
    .await
    .expect("bind")
    .with_connect_state(cs);
    let addr = server.local_addr().expect("addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 1. Health endpoint
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write");
    let (st_health, _, body_health) = read_http_response(&mut s).await;
    assert!(st_health.starts_with("HTTP/1.1 200 OK"));
    assert!(String::from_utf8_lossy(&body_health).contains("\"ok\""));

    // 2. Direct OpenAI gateway request succeeds
    let openai_body = r#"{"model":"gpt-4o","messages":[]}"#;
    let req_openai = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{openai_body}",
        openai_body.len()
    );
    s.write_all(req_openai.as_bytes()).await.expect("write");
    let (st_openai, _, _) = read_http_response(&mut s).await;
    assert!(st_openai.starts_with("HTTP/1.1 200 OK"), "got: {st_openai}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 3. Direct Gemini gateway request for disallowed model in URL path -> 403 Forbidden!
    let gemini_body = r#"{"contents":[]}"#;
    let req_gemini = format!(
        "POST /v1beta/models/gemini-2.5-pro:generateContent HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{gemini_body}",
        gemini_body.len()
    );
    s.write_all(req_gemini.as_bytes()).await.expect("write");
    let (st_gemini, _, body_gemini) = read_http_response(&mut s).await;
    assert!(
        st_gemini.starts_with("HTTP/1.1 403 Forbidden"),
        "disallowed Gemini path model must return 403, got: {st_gemini}"
    );
    assert!(String::from_utf8_lossy(&body_gemini).contains("model_not_allowed"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(());
    let _ = task.await;
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn daemon_ipc_budget_sync_and_offline_persistence_fallback() {
    use sanctum_proxy::DaemonIpcSync;
    use sanctum_types::ipc::{read_frame, write_frame, IpcCommand, IpcMessage, IpcResponse};
    use sanctum_types::ipc_transport::{IpcEndpoint, IpcListener};
    use std::time::Duration;

    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sanctum.sock");
    let state_file = dir.path().join("budget_fallback.json");
    let token = sanctum_types::auth::generate_token().expect("token");
    sanctum_types::auth::write_token(dir.path(), &token).expect("write token");

    let endpoint = IpcEndpoint::Unix(sock_path.clone());
    let listener = IpcListener::bind(&endpoint).expect("bind mock daemon IPC");

    let seen_commands: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_commands);
    let expected_token = token.clone();
    let (daemon_stop_tx, mut daemon_stop_rx) = oneshot::channel::<()>();

    let ledger_path = state_file.clone();
    // Mock daemon IPC loop: accepts 2 commands (CheckBudget -> allow, RecordUsage -> Ok), then stops.
    let daemon_task = tokio::spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = &mut daemon_stop_rx => break,
                res = listener.accept() => match res {
                    Ok(s) => s,
                    Err(_) => break,
                }
            };
            let payload = read_frame(&mut stream).await.expect("read IPC frame");
            let msg: IpcMessage = serde_json::from_slice(&payload).expect("parse IpcMessage");
            assert_eq!(msg.auth_token.as_deref(), Some(expected_token.as_str()));

            let resp = match msg.command {
                IpcCommand::CheckBudget { provider, .. } => {
                    seen_clone.lock().unwrap().push(format!("check:{provider}"));
                    IpcResponse::BudgetCheck {
                        binding_limit: Some(false),
                        allowed: true,
                        warning: None,
                        reason: None,
                        session_spent_cents: 0,
                        daily_spent_cents: 0,
                    }
                }
                IpcCommand::RecordUsage {
                    provider,
                    model,
                    input_tokens,
                    usage_id,
                    ..
                } => {
                    seen_clone
                        .lock()
                        .unwrap()
                        .push(format!("record:{provider}:{model}:{input_tokens}"));
                    let usage = sanctum_budget::TokenUsage {
                        provider: BudgetProvider::OpenAI,
                        model,
                        input_tokens,
                        output_tokens: 0,
                        cache_creation_tokens: 0,
                        cache_creation_1h_tokens: 0,
                        cache_read_tokens: 0,
                        thinking_tokens: 0,
                    };
                    BudgetTracker::record_to_file(
                        &ledger_path,
                        &BudgetConfig::default(),
                        &usage,
                        &usage_id.unwrap(),
                    )
                    .expect("commit fake daemon charge");
                    IpcResponse::Ok {
                        message: "recorded".to_owned(),
                    }
                }
                _ => IpcResponse::Error {
                    message: "unexpected".to_owned(),
                },
            };

            let resp_bytes = serde_json::to_vec(&resp).expect("serialize resp");
            write_frame(&mut stream, &resp_bytes)
                .await
                .expect("write resp");
        }
    });

    let (mock_addr, _, _) = spawn_mock_llm_server().await;
    let ca_id = ca::generate_ca(365).expect("CA");
    let budget_cfg = BudgetConfig::default();
    let proxy_cfg = ProxyConfig {
        enabled: true,
        mode: ProxyMode::Gateway,
        ..ProxyConfig::default()
    };

    let client = sanctum_proxy::handler::build_shared_client().expect("client");
    let handler_state = HandlerState::new(
        client,
        BudgetTracker::new(&budget_cfg),
        budget_cfg.clone(),
        proxy_cfg.clone(),
    )
    .with_daemon_sync(DaemonIpcSync::new(endpoint, Some(dir.path().to_path_buf())))
    .with_state_file(state_file.clone());

    let mut cs = ConnectState::new(handler_state, ca_id);
    cs.upstream_addr_override = Some(mock_addr);
    cs.upstream_scheme_override = Some("http".to_owned());

    let server = ProxyServer::bind(
        "127.0.0.1:0",
        BudgetTracker::new(&budget_cfg),
        budget_cfg.clone(),
        proxy_cfg,
    )
    .await
    .expect("bind")
    .with_connect_state(cs);
    let addr = server.local_addr().expect("addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // Request 1 while daemon is ONLINE: must sync CheckBudget + RecordUsage over IPC!
    let body = r#"{"model":"gpt-4o","messages":[]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s1 = TcpStream::connect(addr).await.expect("connect");
    s1.write_all(req.as_bytes()).await.expect("write");
    let (st1, _, _) = read_http_response(&mut s1).await;
    assert!(st1.starts_with("HTTP/1.1 200 OK"));

    {
        let cmds = seen_commands.lock().unwrap().clone();
        assert_eq!(
            cmds.len(),
            2,
            "expected CheckBudget + RecordUsage: {cmds:?}"
        );
        assert_eq!(cmds[0], "check:openai");
        assert_eq!(cmds[1], "record:openai:gpt-4o:1000000");
    }

    // Stop the mock daemon and remove socket so daemon is now OFFLINE.
    let _ = daemon_stop_tx.send(());
    let _ = daemon_task.await;
    let _ = std::fs::remove_file(&sock_path);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Request 2 while daemon is OFFLINE: must fall back to local tracker AND persist state_file!
    let mut s2 = TcpStream::connect(addr).await.expect("connect");
    s2.write_all(req.as_bytes()).await.expect("write");
    let (st2, _, _) = read_http_response(&mut s2).await;
    assert!(st2.starts_with("HTTP/1.1 200 OK"));

    assert!(
        state_file.exists(),
        "offline fallback must persist budget state file immediately"
    );
    let reloaded = BudgetTracker::load_from_file(&state_file, &budget_cfg).expect("reload");
    assert_eq!(
        reloaded.status(BudgetProvider::OpenAI).session_spent_cents,
        500
    );

    let _ = shutdown_tx.send(());
    let _ = proxy_task.await;
}

/// Real loopback test proving Sanctum's Registry-Boundary Package Firewall enforces
/// `OpenSSF` MAL-* advisories, release-age cooldowns, tarball URL rewriting, and `PyPI`
/// binary-only filtering over live localhost HTTP requests.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_registry_firewall_blocks_malware_and_enforces_release_age_on_npm_and_pypi() {
    let mock_reg = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock registry");
    let mock_reg_addr = mock_reg.local_addr().expect("mock reg addr");

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = mock_reg.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (first_line, _, request_body) = read_http_response(&mut sock).await;
                let path = first_line.split_whitespace().nth(1).unwrap_or("");

                let (status, ct, body) = if path == "/v1/querybatch" {
                    let payload: serde_json::Value =
                        serde_json::from_slice(&request_body).expect("query JSON");
                    let results: Vec<_> = payload["queries"]
                        .as_array()
                        .expect("ordered batch")
                        .iter()
                        .map(|q| {
                            assert!(q["version"].is_string());
                            if q["package"]["name"] == "evil-npm" && q["version"] == "1.0.0" {
                                serde_json::json!({"vulns":[{"id":"MAL-2026-9001"}]})
                            } else {
                                serde_json::json!({})
                            }
                        })
                        .collect();
                    (
                        "200 OK",
                        "application/json",
                        serde_json::json!({"results": results}).to_string(),
                    )
                } else if path == "/evil-npm" {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"name":"evil-npm","time":{"1.0.0":"2024-01-01T00:00:00Z"},"versions":{"1.0.0":{"version":"1.0.0"}}}"#
                            .to_owned(),
                    )
                } else if path == "/mature-pkg" {
                    let now_recent = (time::OffsetDateTime::now_utc() - time::Duration::hours(1))
                        .format(&time::format_description::well_known::Rfc3339)
                        .expect("fmt recent");
                    let body = format!(
                        r#"{{
                            "name": "mature-pkg",
                            "dist-tags": {{ "latest": "2.0.0" }},
                            "time": {{
                                "1.0.0": "2024-01-01T00:00:00Z",
                                "2.0.0": "{now_recent}"
                            }},
                            "versions": {{
                                "1.0.0": {{
                                    "version": "1.0.0",
                                    "dist": {{
                                        "integrity": "sha512-YuG1LpegalPn7Qaa7Pt9x4aFpNtVrfgyXc0wJdkUbuR39ZXiiOQ0LdBfJ5TyzJz4LhKdYUTdGBtEEcvM414I8w==",
                                        "tarball": "https://registry.npmjs.org/mature-pkg/-/mature-pkg-1.0.0.tgz"
                                    }}
                                }},
                                "2.0.0": {{
                                    "version": "2.0.0",
                                    "dist": {{
                                        "integrity": "sha512-too-new",
                                        "tarball": "https://registry.npmjs.org/mature-pkg/-/mature-pkg-2.0.0.tgz"
                                    }}
                                }}
                            }}
                        }}"#
                    );
                    ("200 OK", "application/json", body)
                } else if path == "/mature-pkg/-/mature-pkg-1.0.0.tgz" {
                    (
                        "200 OK",
                        "application/octet-stream",
                        "fixture package bytes".to_owned(),
                    )
                } else if path == "/pypi/pydemo/json" {
                    (
                        "200 OK",
                        "application/json",
                        r#"{
                            "info": { "name": "pydemo" },
                            "releases": {
                                "1.0.0": [
                                    {
                                        "filename": "pydemo-1.0.0-py3-none-any.whl",
                                        "packagetype": "bdist_wheel",
                                        "upload_time_iso_8601": "2024-06-01T00:00:00Z",
                                        "yanked": false,
                                        "url": "https://files.pythonhosted.org/pydemo-1.0.0-py3-none-any.whl",
                                        "digests": { "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
                                    },
                                    {
                                        "filename": "pydemo-1.0.0.tar.gz",
                                        "packagetype": "sdist",
                                        "upload_time_iso_8601": "2024-06-01T00:00:00Z",
                                        "yanked": false,
                                        "url": "https://files.pythonhosted.org/pydemo-1.0.0.tar.gz",
                                        "digests": { "sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }
                                    }
                                ]
                            }
                        }"#
                        .to_owned(),
                    )
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#.to_owned(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut full_cfg = sanctum_types::config::SanctumConfig::default();
    full_cfg.packages.min_age_hours = 48;
    full_cfg.packages.action_on_new_package = sanctum_types::config::PolicyAction::Block;
    full_cfg.sentinel.pip.require_binary_only = true;
    full_cfg.proxy.mode = ProxyMode::Mitm; // Registry firewall works even in MITM-only mode!

    let reg_override = sanctum_proxy::RegistryUpstreamOverride {
        npm_base_url: Some(format!("http://{mock_reg_addr}")),
        pypi_base_url: Some(format!("http://{mock_reg_addr}")),
        osv_query_url: Some(format!("http://{mock_reg_addr}/v1/querybatch")),
    };

    let server = ProxyServer::bind(
        "127.0.0.1:0",
        BudgetTracker::new(&full_cfg.budgets),
        full_cfg.budgets.clone(),
        full_cfg.proxy.clone(),
    )
    .await
    .expect("bind proxy")
    .with_policy(&full_cfg)
    .expect("compile policy")
    .with_registry_override(reg_override);
    let addr = server.local_addr().expect("addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 1. Malicious npm package MUST be blocked with HTTP 403!
    let mut s1 = TcpStream::connect(addr).await.expect("connect");
    s1.write_all(
        b"GET /registry/npm/evil-npm HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write");
    let (st1, _, b1) = read_http_response(&mut s1).await;
    assert!(
        st1.contains("403"),
        "expected 403 Forbidden for MAL-2026-9001, got {st1}"
    );
    assert!(String::from_utf8_lossy(&b1).contains("MAL-2026-9001"));

    // 2. Mature npm package strips 1h-old 2.0.0, preserves 1.0.0, and rewrites tarball URL!
    let mut s2 = TcpStream::connect(addr).await.expect("connect");
    s2.write_all(
        b"GET /registry/npm/mature-pkg HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write");
    let (st2, _, b2) = read_http_response(&mut s2).await;
    assert!(st2.contains("200"), "expected 200 OK, got {st2}");
    let pack: serde_json::Value = serde_json::from_slice(&b2).expect("packument JSON");
    assert!(
        pack["versions"].get("2.0.0").is_none(),
        "too-new 2.0.0 must be stripped"
    );
    assert_eq!(pack["dist-tags"]["latest"].as_str(), Some("1.0.0"));
    assert_eq!(
        pack["versions"]["1.0.0"]["dist"]["tarball"].as_str(),
        Some(
            format!(
                "http://127.0.0.1:{}/registry/npm/mature-pkg/-/mature-pkg-1.0.0.tgz",
                addr.port()
            )
            .as_str()
        )
    );

    // 3. PyPI PEP 503 simple index strips sdist when require_binary_only = true!
    let mut s3 = TcpStream::connect(addr).await.expect("connect");
    s3.write_all(b"GET /registry/pypi/simple/pydemo/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let (st3, _, b3) = read_http_response(&mut s3).await;
    assert!(
        st3.contains("200"),
        "expected 200 OK for PyPI simple index, got {st3}"
    );
    let html = String::from_utf8_lossy(&b3);
    assert!(html.contains("pydemo-1.0.0-py3-none-any.whl#sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(
        !html.contains("pydemo-1.0.0.tar.gz"),
        "sdist must be stripped"
    );

    // A lockfile-resolved tarball reaches this entry point without a packument request.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let prefix = format!("http://{addr}/registry/npm/mature-pkg/-/mature-pkg");
    let accepted = client
        .get(format!("{prefix}-1.0.0.tgz"))
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), 200);
    assert_eq!(
        accepted.bytes().await.unwrap().as_ref(),
        b"fixture package bytes"
    );
    let held = client
        .get(format!("{prefix}-2.0.0.tgz"))
        .send()
        .await
        .unwrap();
    assert_eq!(held.status(), 403);
    assert!(held.text().await.unwrap().contains("minimum release age"));

    let _ = shutdown_tx.send(());
    let _ = proxy_task.await;
}

/// Real loopback test proving SSE responses stream incrementally BEFORE upstream
/// finishes (near-zero TTFT), redact split credentials across chunk boundaries,
/// and record usage cleanly before releasing `PendingCostGuard`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_sse_streams_incrementally_before_upstream_finishes_and_redacts_split_secret() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");

    let (release_chunk2_tx, release_chunk2_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let Ok((mut sock, _)) = upstream_listener.accept().await else {
            return;
        };
        let mut req_buf = vec![0u8; 4096];
        let _ = sock.read(&mut req_buf).await;

        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n\r\n"
        );
        let _ = sock.write_all(headers.as_bytes()).await;

        let chunk1 = "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n";
        let _ = sock
            .write_all(format!("{:x}\r\n{chunk1}\r\n", chunk1.len()).as_bytes())
            .await;
        let _ = sock.flush().await;

        // Block here until the client proves it received chunk 1 BEFORE upstream finishes!
        let _ = release_chunk2_rx.await;

        let chunk2 = concat!(
            "data: {\"id\":\"2\",\"choices\":[{\"delta\":{\"content\":\"sk-proj-abcdefghij\"}}]}\n\n",
            "data: {\"id\":\"3\",\"choices\":[{\"delta\":{\"content\":\"1234567890ABCDEFGHIJ \"}}]}\n\n",
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":0}}\n\n",
            "data: [DONE]\n\n"
        );
        let _ = sock
            .write_all(format!("{:x}\r\n{chunk2}\r\n0\r\n\r\n", chunk2.len()).as_bytes())
            .await;
        let _ = sock.flush().await;
    });

    let ca_id = ca::generate_ca(365).expect("generate CA");
    let budget_cfg = BudgetConfig::default();
    let tracker = BudgetTracker::new(&budget_cfg);
    let proxy_cfg = ProxyConfig {
        mode: ProxyMode::Both,
        ..ProxyConfig::default()
    };

    let server = ProxyServer::bind_with_ca(
        "127.0.0.1:0",
        tracker,
        budget_cfg,
        proxy_cfg,
        ca::generate_ca(365).expect("ca1"),
    )
    .await
    .expect("bind proxy");
    let addr = server.local_addr().expect("addr");
    let shared_state = server.state().clone();

    let mut cs = ConnectState::new(shared_state.clone(), ca_id);
    cs.upstream_addr_override = Some(upstream_addr);
    cs.upstream_scheme_override = Some("http".to_owned());
    let server = server.with_connect_state(cs);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let body = r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut client = TcpStream::connect(addr).await.expect("connect proxy");
    client.write_all(req.as_bytes()).await.expect("write req");
    client.flush().await.expect("flush req");

    // Read incrementally BEFORE releasing chunk 2! If the proxy buffered the stream,
    // this timeout would fail.
    let mut received = Vec::new();
    let mut tmp = [0u8; 2048];
    let got_chunk1 = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let n = client.read(&mut tmp).await.expect("read chunk1");
            assert!(n > 0, "unexpected EOF before chunk 1 arrived");
            received.extend_from_slice(&tmp[..n]);
            if String::from_utf8_lossy(&received).contains("Hello ") {
                break;
            }
        }
    })
    .await;
    assert!(
        got_chunk1.is_ok(),
        "client MUST receive chunk 1 before upstream sends chunk 2 (zero-wait TTFT)"
    );
    let initial_str = String::from_utf8_lossy(&received);
    assert!(
        initial_str
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "streaming response must use chunked transfer encoding: {initial_str}"
    );

    // Now unblock upstream to send the split credential + usage + [DONE].
    let _ = release_chunk2_tx.send(());

    let rest = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut rest_buf = Vec::new();
        client.read_to_end(&mut rest_buf).await.expect("read rest");
        rest_buf
    })
    .await
    .expect("read rest timeout");
    received.extend_from_slice(&rest);

    let full_str = String::from_utf8_lossy(&received);
    assert!(
        full_str.contains("[REDACTED:"),
        "split credential across chunks must be redacted: {full_str}"
    );
    assert!(
        !full_str.contains("sk-proj-abcdefghij"),
        "raw split secret must never appear in stream: {full_str}"
    );
    assert!(full_str.contains("[DONE]"));

    // Completion of the HTTP response follows usage settlement and reservation release.
    assert_eq!(shared_state.pending_cost_for(BudgetProvider::OpenAI), 0);
    assert_eq!(shared_state.pending_cost.load(Ordering::SeqCst), 0);
    let spent = shared_state
        .budget_tracker
        .lock()
        .unwrap()
        .status(BudgetProvider::OpenAI)
        .session_spent_cents;
    assert_eq!(spent, 250, "1M gpt-4o prompt tokens must record 250 cents");

    let _ = shutdown_tx.send(());
    let _ = proxy_task.await;
}

//! Request routing and upstream URL resolution.
//!
//! Validates request paths and query strings to prevent SSRF, path traversal,
//! backslash/percent-encoded traversal, and header injection attacks, then
//! constructs the upstream URL for the target LLM API host.
//!
//! Query string contents are NEVER echoed in error messages to prevent
//! leaking API keys passed via query parameters (e.g. Google Gemini `?key=`).

use crate::error::ProxyError;
use crate::provider::{normalize_hostname, Provider};

/// Characters that must never appear in a forwarded path or query string.
///
/// - `@` can be used for credential injection in URLs (`user:pass@host`)
/// - `\r` and `\n` can be used for HTTP response splitting
/// - `\` is treated as a path separator by some proxies/servers and can bypass
///   slash-only traversal checks
const FORBIDDEN_PATH_CHARS: &[char] = &['@', '\r', '\n', '\\', '\0'];

/// Characters forbidden in query strings (backslashes are rejected in paths;
/// `@`, `\r`, `\n`, `\0` are rejected in queries too).
const FORBIDDEN_QUERY_CHARS: &[char] = &['@', '\r', '\n', '\0'];

/// Resolve the upstream URL for a given provider and request path.
///
/// # Errors
///
/// Returns `ProxyError::InvalidPath` if any validation check fails.
pub fn resolve_upstream(
    provider: &Provider,
    path: &str,
    query: Option<&str>,
) -> Result<String, ProxyError> {
    resolve_upstream_for_host("https", provider.hostname(), None, path, query)
}

/// Resolve the upstream URL for an explicit scheme, host, optional port, path, and query.
///
/// Used for regional endpoints (`us-central1-aiplatform.googleapis.com`),
/// Azure `OpenAI` (`*.openai.azure.com`), AWS Bedrock, and custom hosts.
///
/// # Errors
///
/// Returns `ProxyError::InvalidPath` if path/query validation fails or the
/// resulting URL host does not match the expected normalized hostname.
pub fn resolve_upstream_for_host(
    scheme: &str,
    hostname: &str,
    port: Option<u16>,
    path: &str,
    query: Option<&str>,
) -> Result<String, ProxyError> {
    if scheme != "https" && scheme != "http" {
        return Err(ProxyError::InvalidPath {
            reason: format!("unsupported upstream scheme: '{scheme}'"),
        });
    }

    validate_path(path)?;

    // Validate query string for forbidden characters WITHOUT echoing query values
    // (which may contain sensitive API keys such as Gemini `?key=...`).
    if let Some(q) = query {
        if q.contains(FORBIDDEN_QUERY_CHARS) {
            return Err(ProxyError::InvalidPath {
                reason: "query string contains forbidden characters [REDACTED]".to_owned(),
            });
        }
    }

    let normalized_host = normalize_hostname(hostname);
    if normalized_host.is_empty() || normalized_host.contains(FORBIDDEN_PATH_CHARS) {
        return Err(ProxyError::InvalidPath {
            reason: "invalid upstream hostname".to_owned(),
        });
    }

    let authority = match port {
        Some(p) if !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)) => {
            format!("{normalized_host}:{p}")
        }
        _ => normalized_host.clone(),
    };

    let base = query.map_or_else(
        || format!("{scheme}://{authority}{path}"),
        |q| format!("{scheme}://{authority}{path}?{q}"),
    );

    // Parse and verify the constructed URL to prevent SSRF.
    let parsed = url::Url::parse(&base).map_err(|_| ProxyError::InvalidPath {
        reason: "malformed upstream URL".to_owned(),
    })?;

    let actual_host = parsed
        .host_str()
        .map(normalize_hostname)
        .unwrap_or_default();
    if actual_host != normalized_host {
        return Err(ProxyError::InvalidPath {
            reason: format!("URL host mismatch: expected '{normalized_host}', got '{actual_host}'"),
        });
    }

    Ok(parsed.as_str().to_owned())
}

/// Validate a request path for safety.
///
/// Rejects:
/// - Paths not starting with `/`
/// - `@`, `\r`, `\n`, `\`, `\0` (raw or percent-encoded)
/// - `..` directory traversal segments (raw or percent-encoded such as `%2e%2e`, `%2e.`, `.%2e`)
///
/// # Errors
///
/// Returns `ProxyError::InvalidPath` if the path fails validation.
pub fn validate_path(path: &str) -> Result<(), ProxyError> {
    if !path.starts_with('/') {
        return Err(ProxyError::InvalidPath {
            reason: format!(
                "path must start with '/', got: '{}'",
                truncate_for_log(path)
            ),
        });
    }

    if let Some(pos) = path.find(FORBIDDEN_PATH_CHARS) {
        let ch = path[pos..].chars().next().unwrap_or('?');
        let ch_desc = match ch {
            '\r' => "\\r".to_owned(),
            '\n' => "\\n".to_owned(),
            '\\' => "\\\\".to_owned(),
            '\0' => "\\0".to_owned(),
            other => other.to_string(),
        };
        return Err(ProxyError::InvalidPath {
            reason: format!("path contains forbidden character '{ch_desc}' at position {pos}"),
        });
    }

    // Reject path traversal in raw segments.
    if path.split('/').any(|segment| segment == "..") {
        return Err(ProxyError::InvalidPath {
            reason: format!(
                "path contains directory traversal segment '..': '{}'",
                truncate_for_log(path)
            ),
        });
    }

    // Reject percent-encoded traversal (`%2e%2e`, `%2e.`, `.%2e`, double-encoded `%252e%252e`)
    // and percent-encoded backslashes (`%5c`), CRLF (`%0d`, `%0a`), or NUL (`%00`).
    let decoded_once = percent_decode_ascii(path);
    let decoded_twice = percent_decode_ascii(&decoded_once);
    for candidate in [&decoded_once, &decoded_twice] {
        if candidate.contains(['\\', '\r', '\n', '\0']) {
            return Err(ProxyError::InvalidPath {
                reason: "path contains forbidden percent-encoded character".to_owned(),
            });
        }
        if candidate.split('/').any(|segment| segment == "..") {
            return Err(ProxyError::InvalidPath {
                reason: "path contains percent-encoded directory traversal segment '..'".to_owned(),
            });
        }
    }

    Ok(())
}

/// Decode `%XX` ASCII hex escape sequences for security normalization.
fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                out.push(char::from(decoded));
                i += 3;
                continue;
            }
        }
        // Copy UTF-8 character safely
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Truncate a string for safe inclusion in log messages.
///
/// Uses char-boundary-aware slicing so that multi-byte UTF-8 characters
/// are never split, which would cause a panic on `&s[..n]`.
fn truncate_for_log(s: &str) -> String {
    const MAX_LOG_LEN: usize = 80;
    if s.len() <= MAX_LOG_LEN {
        s.to_owned()
    } else {
        let mut end = MAX_LOG_LEN;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut truncated = s[..end].to_owned();
        truncated.push_str("...");
        truncated
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_path_accepted() {
        let result = resolve_upstream(&Provider::OpenAi, "/v1/chat/completions", None);
        assert!(result.is_ok());
        assert_eq!(
            result.unwrap(),
            "https://api.openai.com/v1/chat/completions"
        );
    }

    #[test]
    fn test_valid_path_with_query() {
        let result = resolve_upstream(
            &Provider::Google,
            "/v1/models/gemini-2.5-pro:generateContent",
            Some("key=abc"),
        );
        assert!(result.is_ok());
        let url = result.unwrap();
        assert!(url.contains("key=abc"));
        assert!(url.starts_with("https://generativelanguage.googleapis.com/"));
    }

    #[test]
    fn test_resolve_upstream_regional_host() {
        let url = resolve_upstream_for_host(
            "https",
            "us-central1-aiplatform.googleapis.com",
            Some(443),
            "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent",
            None,
        )
        .unwrap();
        assert!(url.starts_with("https://us-central1-aiplatform.googleapis.com/"));
    }

    #[test]
    fn test_path_with_at_sign_rejected() {
        let result = resolve_upstream(&Provider::OpenAi, "/v1/chat@evil.com/completions", None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, ProxyError::InvalidPath { .. }));
        assert!(err.to_string().contains('@'));
    }

    #[test]
    fn test_path_with_backslash_rejected() {
        assert!(validate_path("/v1\\..\\admin").is_err());
        assert!(validate_path("/v1/%5cadmin").is_err());
        assert!(validate_path("/v1/%5Cadmin").is_err());
    }

    #[test]
    fn test_path_with_percent_encoded_traversal_rejected() {
        assert!(validate_path("/v1/%2e%2e/admin").is_err());
        assert!(validate_path("/v1/%2E%2E/admin").is_err());
        assert!(validate_path("/v1/%2e./admin").is_err());
        assert!(validate_path("/v1/.%2e/admin").is_err());
        assert!(validate_path("/v1/%252e%252e/admin").is_err());
        assert!(validate_path("/v1/a%2f..%2fadmin").is_err());
    }

    #[test]
    fn test_query_error_redacts_secret_key() {
        let result = resolve_upstream(
            &Provider::Google,
            "/v1/models/gemini:generateContent",
            Some("key=AIzaSySuperSecretGeminiKey1234567890&bad=user@evil.com"),
        );
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            !msg.contains("AIzaSySuperSecretGeminiKey"),
            "error message must NEVER leak query string secrets: {msg}"
        );
        assert!(msg.contains("query string"));
    }

    #[test]
    fn test_path_with_crlf_rejected() {
        let result = resolve_upstream(&Provider::Anthropic, "/v1/messages\r\nHost: evil.com", None);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ProxyError::InvalidPath { .. }
        ));
    }

    #[test]
    fn test_path_with_newline_rejected() {
        let result = resolve_upstream(&Provider::OpenAi, "/v1/chat\nInjection: yes", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_path_not_starting_with_slash_rejected() {
        let result = resolve_upstream(&Provider::OpenAi, "v1/chat/completions", None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, ProxyError::InvalidPath { .. }));
        assert!(err.to_string().contains("must start with '/'"));
    }

    #[test]
    fn test_path_empty_rejected() {
        assert!(resolve_upstream(&Provider::OpenAi, "", None).is_err());
    }

    #[test]
    fn test_all_providers_resolve() {
        for provider in &[Provider::OpenAi, Provider::Anthropic, Provider::Google] {
            let result = resolve_upstream(provider, "/v1/test", None);
            assert!(result.is_ok(), "failed for {provider:?}");
            assert!(result.unwrap().contains(provider.hostname()));
        }
    }

    #[test]
    fn test_validate_path_standalone() {
        assert!(validate_path("/v1/chat").is_ok());
        assert!(validate_path("/").is_ok());
        assert!(validate_path("no-slash").is_err());
        assert!(validate_path("/with@at").is_err());
        assert!(validate_path("/with\nnewline").is_err());
        assert!(validate_path("/with\rcarriage").is_err());
        assert!(validate_path("/with\\backslash").is_err());
    }

    #[test]
    fn test_truncate_for_log_short_and_long_and_multibyte() {
        assert_eq!(truncate_for_log("short"), "short");
        assert_eq!(truncate_for_log(""), "");
        let exact = "a".repeat(80);
        assert_eq!(truncate_for_log(&exact), exact);
        let over = "a".repeat(81);
        assert_eq!(truncate_for_log(&over).len(), 83);
        let chinese = "\u{4e16}".repeat(27);
        let tr = truncate_for_log(&chinese);
        assert!(tr.ends_with("..."));
        assert_eq!(tr[..tr.len() - 3].chars().count(), 26);
    }

    #[test]
    fn test_query_validation() {
        assert!(resolve_upstream(&Provider::OpenAi, "/v1/chat", Some("user@evil.com")).is_err());
        assert!(resolve_upstream(&Provider::OpenAi, "/v1/chat", Some("foo\rbar")).is_err());
        assert!(resolve_upstream(&Provider::OpenAi, "/v1/chat", Some("foo\nbar")).is_err());
        assert!(resolve_upstream(
            &Provider::OpenAi,
            "/v1/chat",
            Some("model=gpt-4&stream=true")
        )
        .is_ok());
        assert!(resolve_upstream(&Provider::OpenAi, "/v1/chat", Some("")).is_ok());
    }

    #[test]
    fn test_path_traversal_tests() {
        assert!(validate_path("/v1/../admin").is_err());
        assert!(validate_path("/v1/path..name").is_ok());
        assert!(validate_path("/v1/..").is_err());
    }
}

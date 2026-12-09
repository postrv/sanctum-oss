//! Google Gemini API response parser.

use crate::error::BudgetError;
use crate::parser::TokenUsage;
use crate::provider::Provider;

/// Parse token usage from a Google Gemini API response object.
///
/// Extracts `promptTokenCount`, `candidatesTokenCount` (defaulting to 0 when
/// omitted, e.g. safety-filtered or thinking-only responses), `thoughtsTokenCount`,
/// and `cachedContentTokenCount`. Falls back to `"unknown"` if `modelVersion` is absent.
pub(super) fn parse_google(value: &serde_json::Value) -> Result<TokenUsage, BudgetError> {
    let model = value
        .get("modelVersion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown")
        .to_string();

    let usage_metadata = value.get("usageMetadata").ok_or_else(|| {
        BudgetError::ParseError("missing 'usageMetadata' field in Google response".into())
    })?;

    let input_tokens = usage_metadata
        .get("promptTokenCount")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            BudgetError::ParseError(
                "missing 'usageMetadata.promptTokenCount' in Google response".into(),
            )
        })?;

    let output_tokens = usage_metadata
        .get("candidatesTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let thinking_tokens = usage_metadata
        .get("thoughtsTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let cache_read_tokens = usage_metadata
        .get("cachedContentTokenCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    Ok(TokenUsage {
        provider: Provider::Google,
        model,
        input_tokens,
        output_tokens,
        cache_creation_tokens: 0,
        cache_creation_1h_tokens: 0,
        cache_read_tokens,
        thinking_tokens,
    })
}

/// Parse token usage from a Google Gemini non-SSE `streamGenerateContent` JSON array.
///
/// Walks backwards to find the last chunk carrying `usageMetadata` (which contains
/// the cumulative final counts), borrowing `modelVersion` from an earlier chunk if
/// the last chunk omits it.
pub(super) fn parse_google_array(arr: &[serde_json::Value]) -> Result<TokenUsage, BudgetError> {
    let fallback_model = arr
        .iter()
        .find_map(|item| item.get("modelVersion").and_then(serde_json::Value::as_str))
        .map(str::to_owned);

    for item in arr.iter().rev() {
        if item.get("usageMetadata").is_some() {
            if let Ok(mut usage) = parse_google(item) {
                if usage.model == "unknown" {
                    if let Some(ref model) = fallback_model {
                        usage.model.clone_from(model);
                    }
                }
                return Ok(usage);
            }
        }
    }

    Err(BudgetError::ParseError(
        "response JSON array contains no Gemini usageMetadata".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_google_response() {
        let json = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [{"text": "Hello!"}],
                    "role": "model"
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 4096,
                "candidatesTokenCount": 1024,
                "thoughtsTokenCount": 512,
                "cachedContentTokenCount": 2048,
                "totalTokenCount": 5632
            },
            "modelVersion": "gemini-2.5-pro-preview-03-25"
        });

        let result = parse_google(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.provider, Provider::Google);
        assert_eq!(data.model, "gemini-2.5-pro-preview-03-25");
        assert_eq!(data.input_tokens, 4096);
        assert_eq!(data.output_tokens, 1024);
        assert_eq!(data.thinking_tokens, 512);
        assert_eq!(data.cache_read_tokens, 2048);
    }

    #[test]
    fn missing_model_version_falls_back_gracefully() {
        let json = serde_json::json!({
            "usageMetadata": {
                "promptTokenCount": 100,
                "candidatesTokenCount": 50
            }
        });
        let result = parse_google(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.model, "unknown");
        assert_eq!(data.input_tokens, 100);
        assert_eq!(data.output_tokens, 50);
    }

    #[test]
    fn missing_usage_metadata() {
        let json = serde_json::json!({
            "modelVersion": "gemini-2.5-pro"
        });
        assert!(parse_google(&json).is_err());
    }

    #[test]
    fn missing_prompt_token_count() {
        let json = serde_json::json!({
            "modelVersion": "gemini-2.5-pro",
            "usageMetadata": {
                "candidatesTokenCount": 50
            }
        });
        assert!(parse_google(&json).is_err());
    }

    #[test]
    fn missing_candidates_token_count_defaults_to_zero() {
        let json = serde_json::json!({
            "modelVersion": "gemini-2.5-pro",
            "usageMetadata": {
                "promptTokenCount": 100,
                "thoughtsTokenCount": 40
            }
        });
        let result = parse_google(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.input_tokens, 100);
        assert_eq!(data.output_tokens, 0);
        assert_eq!(data.thinking_tokens, 40);
    }
}

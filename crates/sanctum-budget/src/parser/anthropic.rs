//! Anthropic API response parser.

use crate::error::BudgetError;
use crate::parser::TokenUsage;
use crate::provider::Provider;

/// Parse token usage from an Anthropic messages API response.
///
/// Extracts `input_tokens`, `output_tokens`, `cache_creation_input_tokens`,
/// and `cache_read_input_tokens`.
pub(super) fn parse_anthropic(value: &serde_json::Value) -> Result<TokenUsage, BudgetError> {
    let model = value
        .get("model")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            BudgetError::ParseError("missing 'model' field in Anthropic response".into())
        })?
        .to_string();

    let usage = value.get("usage").ok_or_else(|| {
        BudgetError::ParseError("missing 'usage' field in Anthropic response".into())
    })?;

    let input_tokens = usage
        .get("input_tokens")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            BudgetError::ParseError("missing 'usage.input_tokens' in Anthropic response".into())
        })?;

    let output_tokens = usage
        .get("output_tokens")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            BudgetError::ParseError("missing 'usage.output_tokens' in Anthropic response".into())
        })?;

    let total_cache_creation_tokens = usage
        .get("cache_creation_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let cache_creation_1h_tokens = usage
        .get("cache_creation")
        .and_then(|c| c.get("ephemeral_1h_input_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let cache_creation_tokens = usage
        .get("cache_creation")
        .and_then(|c| c.get("ephemeral_5m_input_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| total_cache_creation_tokens.saturating_sub(cache_creation_1h_tokens));

    let cache_read_tokens = usage
        .get("cache_read_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    Ok(TokenUsage {
        provider: Provider::Anthropic,
        model,
        input_tokens,
        output_tokens,
        cache_creation_tokens,
        cache_creation_1h_tokens,
        cache_read_tokens,
        thinking_tokens: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_anthropic_response() {
        let json = serde_json::json!({
            "id": "msg_abc123",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-6-20260320",
            "content": [{
                "type": "text",
                "text": "Hello!"
            }],
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": 2048,
                "output_tokens": 512,
                "cache_creation_input_tokens": 4096,
                "cache_read_input_tokens": 8192
            }
        });

        let result = parse_anthropic(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.provider, Provider::Anthropic);
        assert_eq!(data.model, "claude-sonnet-4-6-20260320");
        assert_eq!(data.input_tokens, 2048);
        assert_eq!(data.output_tokens, 512);
        assert_eq!(data.cache_creation_tokens, 4096);
        assert_eq!(data.cache_creation_1h_tokens, 0);
        assert_eq!(data.cache_read_tokens, 8192);
    }

    #[test]
    fn parse_anthropic_1h_and_5m_cache_creation_breakdown() {
        let json = serde_json::json!({
            "id": "msg_cache_1h",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-6",
            "usage": {
                "input_tokens": 1000,
                "output_tokens": 200,
                "cache_creation_input_tokens": 5000,
                "cache_creation": {
                    "ephemeral_5m_input_tokens": 2000,
                    "ephemeral_1h_input_tokens": 3000
                },
                "cache_read_input_tokens": 500
            }
        });
        let result = parse_anthropic(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.cache_creation_tokens, 2000);
        assert_eq!(data.cache_creation_1h_tokens, 3000);
        assert_eq!(data.cache_read_tokens, 500);
    }

    #[test]
    fn missing_model_field() {
        let json = serde_json::json!({
            "type": "message",
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50
            }
        });
        assert!(parse_anthropic(&json).is_err());
    }

    #[test]
    fn missing_usage_field() {
        let json = serde_json::json!({
            "type": "message",
            "model": "claude-sonnet-4-6-20260320"
        });
        assert!(parse_anthropic(&json).is_err());
    }

    #[test]
    fn missing_input_tokens() {
        let json = serde_json::json!({
            "type": "message",
            "model": "claude-sonnet-4-6-20260320",
            "usage": {
                "output_tokens": 50
            }
        });
        assert!(parse_anthropic(&json).is_err());
    }

    #[test]
    fn missing_output_tokens() {
        let json = serde_json::json!({
            "type": "message",
            "model": "claude-sonnet-4-6-20260320",
            "usage": {
                "input_tokens": 100
            }
        });
        assert!(parse_anthropic(&json).is_err());
    }
}

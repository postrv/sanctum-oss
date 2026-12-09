//! `OpenAI` API response parser.
//!
//! Supports:
//! - Chat Completions (`/v1/chat/completions`) with `prompt_tokens` / `completion_tokens`
//!   and `prompt_tokens_details.cached_tokens` / `completion_tokens_details.reasoning_tokens`
//! - Responses API (`/v1/responses`) with `input_tokens` / `output_tokens` (direct or
//!   nested under `"response"`)
//! - Embeddings (`/v1/embeddings`) with `prompt_tokens` and no `completion_tokens`

use crate::error::BudgetError;
use crate::parser::TokenUsage;
use crate::provider::Provider;

/// Parse token usage from an `OpenAI` API response (Chat Completions, Responses API, or Embeddings).
pub(super) fn parse_openai(value: &serde_json::Value) -> Result<TokenUsage, BudgetError> {
    // Support Responses API event wrapper: `{"type": "response.completed", "response": {...}}`
    let root = value.get("response").unwrap_or(value);

    let model = root
        .get("model")
        .or_else(|| value.get("model"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| BudgetError::ParseError("missing 'model' field in OpenAI response".into()))?
        .to_string();

    let usage = root
        .get("usage")
        .or_else(|| value.get("usage"))
        .ok_or_else(|| {
            BudgetError::ParseError("missing 'usage' field in OpenAI response".into())
        })?;

    // Check Responses API format (`input_tokens` / `output_tokens`) first.
    if let Some(input_tokens) = usage
        .get("input_tokens")
        .and_then(serde_json::Value::as_u64)
    {
        let output_tokens = usage
            .get("output_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let cache_read_tokens = usage
            .get("input_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let thinking_tokens = usage
            .get("output_tokens_details")
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);

        return Ok(TokenUsage {
            provider: Provider::OpenAI,
            model,
            input_tokens,
            output_tokens,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens,
            thinking_tokens,
        });
    }

    // Chat Completions / Embeddings format (`prompt_tokens`).
    let input_tokens = usage
        .get("prompt_tokens")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            BudgetError::ParseError("missing 'usage.prompt_tokens' in OpenAI response".into())
        })?;

    let is_embedding_like = root
        .get("object")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|o| o == "list" || o == "embedding")
        || model.to_ascii_lowercase().contains("embedding")
        || usage
            .get("total_tokens")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|total| total == input_tokens);

    let output_tokens = match usage
        .get("completion_tokens")
        .and_then(serde_json::Value::as_u64)
    {
        Some(tokens) => tokens,
        None if is_embedding_like => 0,
        None => {
            return Err(BudgetError::ParseError(
                "missing 'usage.completion_tokens' in OpenAI response".into(),
            ));
        }
    };

    let cache_read_tokens = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let thinking_tokens = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    Ok(TokenUsage {
        provider: Provider::OpenAI,
        model,
        input_tokens,
        output_tokens,
        cache_creation_tokens: 0,
        cache_creation_1h_tokens: 0,
        cache_read_tokens,
        thinking_tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_openai_response() {
        let json = serde_json::json!({
            "id": "chatcmpl-abc123",
            "object": "chat.completion",
            "model": "gpt-4o-2024-05-13",
            "usage": {
                "prompt_tokens": 1500,
                "completion_tokens": 800,
                "total_tokens": 2300,
                "prompt_tokens_details": {
                    "cached_tokens": 500
                }
            },
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Hello!"
                },
                "finish_reason": "stop"
            }]
        });

        let result = parse_openai(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.model, "gpt-4o-2024-05-13");
        assert_eq!(data.input_tokens, 1500);
        assert_eq!(data.output_tokens, 800);
        assert_eq!(data.cache_read_tokens, 500);
    }

    #[test]
    fn parse_openai_responses_api_direct() {
        let json = serde_json::json!({
            "id": "resp_abc",
            "object": "response",
            "model": "gpt-5.4",
            "usage": {
                "input_tokens": 2000,
                "output_tokens": 600,
                "input_tokens_details": { "cached_tokens": 1200 },
                "output_tokens_details": { "reasoning_tokens": 300 }
            }
        });

        let result = parse_openai(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.model, "gpt-5.4");
        assert_eq!(data.input_tokens, 2000);
        assert_eq!(data.output_tokens, 600);
        assert_eq!(data.cache_read_tokens, 1200);
        assert_eq!(data.thinking_tokens, 300);
    }

    #[test]
    fn parse_openai_embeddings_response() {
        let json = serde_json::json!({
            "object": "list",
            "model": "text-embedding-3-small",
            "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
            "usage": {
                "prompt_tokens": 128,
                "total_tokens": 128
            }
        });

        let result = parse_openai(&json);
        assert!(result.is_ok());
        let Ok(data) = result else { return };
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.model, "text-embedding-3-small");
        assert_eq!(data.input_tokens, 128);
        assert_eq!(data.output_tokens, 0);
    }

    #[test]
    fn missing_model_field() {
        let json = serde_json::json!({
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50
            }
        });
        assert!(parse_openai(&json).is_err());
    }

    #[test]
    fn missing_usage_field() {
        let json = serde_json::json!({
            "model": "gpt-4o"
        });
        assert!(parse_openai(&json).is_err());
    }

    #[test]
    fn missing_prompt_tokens() {
        let json = serde_json::json!({
            "model": "gpt-4o",
            "usage": {
                "completion_tokens": 50
            }
        });
        assert!(parse_openai(&json).is_err());
    }

    #[test]
    fn missing_completion_tokens() {
        let json = serde_json::json!({
            "model": "gpt-4o",
            "usage": {
                "prompt_tokens": 100
            }
        });
        assert!(parse_openai(&json).is_err());
    }
}

//! API response parsers for extracting token usage data.
//!
//! Supports auto-detection of provider from response JSON structure,
//! as well as explicit per-provider parsing.

mod anthropic;
mod google;
mod openai;

use crate::error::BudgetError;
use crate::provider::Provider;

/// Extracted token usage data from an LLM API response (legacy summary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageData {
    /// The provider that served the request.
    pub provider: Provider,
    /// The model identifier from the response.
    pub model: String,
    /// Number of input (prompt) tokens consumed.
    pub input_tokens: u64,
    /// Number of output (completion) tokens consumed.
    pub output_tokens: u64,
}

/// Detailed token usage data including prompt caching and reasoning/thinking tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUsage {
    /// The provider that served the request.
    pub provider: Provider,
    /// The model identifier from the response.
    pub model: String,
    /// Number of input (prompt) tokens consumed.
    pub input_tokens: u64,
    /// Number of output (completion) tokens consumed.
    pub output_tokens: u64,
    /// Number of 5-minute prompt-cache creation input tokens (e.g., Anthropic `cache_creation_input_tokens`).
    pub cache_creation_tokens: u64,
    /// Number of 1-hour prompt-cache creation input tokens (e.g., Anthropic `cache_creation.ephemeral_1h_input_tokens`).
    pub cache_creation_1h_tokens: u64,
    /// Number of prompt-cache read input tokens (e.g., Anthropic `cache_read_input_tokens`,
    /// `OpenAI` `cached_tokens`, Google `cachedContentTokenCount`).
    pub cache_read_tokens: u64,
    /// Number of reasoning / thinking tokens (e.g., Google `thoughtsTokenCount`,
    /// `OpenAI` `reasoning_tokens`).
    pub thinking_tokens: u64,
}

impl TokenUsage {
    /// Attribute a parsed response to its billing provider, preserving the chargeable
    /// counts when its wire dialect uses different cache or reasoning conventions.
    #[must_use]
    pub fn for_provider(mut self, provider: Provider) -> Self {
        if provider != self.provider {
            match (
                self.provider.input_excludes_cache_reads(&self.model),
                provider.input_excludes_cache_reads(&self.model),
            ) {
                (true, false) => {
                    self.input_tokens = self.input_tokens.saturating_add(self.cache_read_tokens);
                }
                (false, true) => {
                    self.input_tokens = self.input_tokens.saturating_sub(self.cache_read_tokens);
                }
                _ => {}
            }
            if self.provider == Provider::Google {
                self.output_tokens = self.output_tokens.saturating_add(self.thinking_tokens);
            } else if provider == Provider::Google {
                self.output_tokens = self.output_tokens.saturating_sub(self.thinking_tokens);
            }
            self.provider = provider;
        }
        self
    }
}

impl From<&UsageData> for TokenUsage {
    fn from(usage: &UsageData) -> Self {
        Self {
            provider: usage.provider,
            model: usage.model.clone(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 0,
        }
    }
}

impl From<UsageData> for TokenUsage {
    fn from(usage: UsageData) -> Self {
        Self {
            provider: usage.provider,
            model: usage.model,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 0,
        }
    }
}

impl From<TokenUsage> for UsageData {
    fn from(usage: TokenUsage) -> Self {
        Self {
            provider: usage.provider,
            model: usage.model,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
        }
    }
}

impl From<&TokenUsage> for UsageData {
    fn from(usage: &TokenUsage) -> Self {
        Self {
            provider: usage.provider,
            model: usage.model.clone(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
        }
    }
}

/// Parse detailed token usage using an optional explicit API dialect override
/// (`"openai"`, `"openai_responses"`, `"anthropic"`, `"google"`).
///
/// When `api_format` is `None`, falls back to [`parse_token_usage`] auto-detection.
///
/// # Errors
///
/// Returns `BudgetError::ParseError` if the JSON is malformed or missing
/// required usage fields for the selected dialect.
pub fn parse_token_usage_with_format(
    body: &str,
    api_format: Option<&str>,
) -> Result<TokenUsage, BudgetError> {
    let Some(format) = api_format else {
        return parse_token_usage(body);
    };
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| BudgetError::ParseError(e.to_string()))?;
    match format {
        "anthropic" => anthropic::parse_anthropic(&value),
        "google" => value.as_array().map_or_else(
            || google::parse_google(&value),
            |arr| google::parse_google_array(arr),
        ),
        "openai" | "openai_responses" => openai::parse_openai(&value),
        _ => parse_token_usage(body),
    }
}

/// Parse detailed token usage (including cache and thinking tokens) from an API response body.
///
/// Detection heuristics:
/// - JSON arrays are checked as Google Gemini non-SSE `streamGenerateContent` chunk arrays.
/// - `OpenAI` Responses API objects (`"object": "response"`, `"type": "response.*"` with
///   `"response"` wrapper) are routed to the `OpenAI` parser (NOT Anthropic).
/// - Anthropic responses have `"type"` (e.g. `"message"`) alongside `"usage"`.
/// - Google responses contain a top-level `"usageMetadata"` field.
/// - Everything else is parsed as `OpenAI`-compatible format.
///
/// # Errors
///
/// Returns `BudgetError::ParseError` if the JSON is malformed or missing
/// required usage fields.
pub fn parse_token_usage(body: &str) -> Result<TokenUsage, BudgetError> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| BudgetError::ParseError(e.to_string()))?;

    // Gemini non-SSE `streamGenerateContent` returns a JSON array of chunk objects.
    if let Some(arr) = value.as_array() {
        return google::parse_google_array(arr);
    }

    let obj = value
        .as_object()
        .ok_or_else(|| BudgetError::ParseError("response is not a JSON object".to_string()))?;

    // Google responses have a "usageMetadata" field.
    if obj.contains_key("usageMetadata") {
        return google::parse_google(&value);
    }

    // OpenAI Responses API: `{"object": "response", ...}` or event `{"type": "response.completed", "response": {...}}`.
    let is_openai_responses_event = obj
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|t| t.starts_with("response."));
    let is_openai_responses_object = obj
        .get("object")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|o| o == "response");

    if is_openai_responses_event || is_openai_responses_object {
        return openai::parse_openai(&value);
    }

    // Anthropic responses have a "type" field (e.g. "message") at top level alongside "usage".
    if obj.contains_key("type") && obj.contains_key("usage") {
        return anthropic::parse_anthropic(&value);
    }

    // Default to OpenAI-compatible format.
    openai::parse_openai(&value)
}

/// Parse token usage from an API response body, auto-detecting the provider.
///
/// Returns the backward-compatible [`UsageData`] summary. Use
/// [`parse_token_usage`] when cache and thinking token counts are needed.
///
/// # Errors
///
/// Returns `BudgetError::ParseError` if the JSON is malformed or missing
/// required usage fields.
pub fn parse_usage(body: &str) -> Result<UsageData, BudgetError> {
    parse_token_usage(body).map(UsageData::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_detect_openai() {
        let body = r#"{
            "id": "chatcmpl-abc123",
            "object": "chat.completion",
            "model": "gpt-4o-2024-05-13",
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "total_tokens": 150
            },
            "choices": []
        }"#;

        let usage = parse_usage(body);
        assert!(usage.is_ok());
        let Ok(data) = usage else { return };
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.input_tokens, 100);
        assert_eq!(data.output_tokens, 50);
    }

    #[test]
    fn auto_detect_openai_responses_api_not_misrouted_to_anthropic() {
        let body = r#"{
            "type": "response.completed",
            "response": {
                "id": "resp_123",
                "object": "response",
                "model": "gpt-5.4",
                "usage": {
                    "input_tokens": 400,
                    "output_tokens": 120,
                    "input_tokens_details": { "cached_tokens": 200 },
                    "output_tokens_details": { "reasoning_tokens": 50 }
                }
            }
        }"#;

        let usage = parse_token_usage(body);
        assert!(usage.is_ok());
        let Ok(data) = usage else { return };
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.model, "gpt-5.4");
        assert_eq!(data.input_tokens, 400);
        assert_eq!(data.output_tokens, 120);
        assert_eq!(data.cache_read_tokens, 200);
        assert_eq!(data.thinking_tokens, 50);
    }

    #[test]
    fn auto_detect_anthropic() {
        let body = r#"{
            "id": "msg_abc123",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-6-20260320",
            "usage": {
                "input_tokens": 200,
                "output_tokens": 100,
                "cache_creation_input_tokens": 500,
                "cache_read_input_tokens": 1000
            },
            "content": []
        }"#;

        let usage = parse_token_usage(body);
        assert!(usage.is_ok());
        let Ok(data) = usage else { return };
        assert_eq!(data.provider, Provider::Anthropic);
        assert_eq!(data.input_tokens, 200);
        assert_eq!(data.output_tokens, 100);
        assert_eq!(data.cache_creation_tokens, 500);
        assert_eq!(data.cache_read_tokens, 1000);
    }

    #[test]
    fn auto_detect_google() {
        let body = r#"{
            "candidates": [],
            "usageMetadata": {
                "promptTokenCount": 300,
                "candidatesTokenCount": 150,
                "thoughtsTokenCount": 80,
                "cachedContentTokenCount": 100,
                "totalTokenCount": 530
            },
            "modelVersion": "gemini-2.5-pro-preview-03-25"
        }"#;

        let usage = parse_token_usage(body);
        assert!(usage.is_ok());
        let Ok(data) = usage else { return };
        assert_eq!(data.provider, Provider::Google);
        assert_eq!(data.input_tokens, 300);
        assert_eq!(data.output_tokens, 150);
        assert_eq!(data.thinking_tokens, 80);
        assert_eq!(data.cache_read_tokens, 100);
    }

    #[test]
    fn auto_detect_google_json_array_stream() {
        let body = r#"[
            {
                "candidates": [{"content": {"parts": [{"text": "Hi"}]}}],
                "modelVersion": "gemini-2.5-flash",
                "usageMetadata": {
                    "promptTokenCount": 250,
                    "candidatesTokenCount": 10
                }
            },
            {
                "candidates": [{"content": {"parts": [{"text": " there"}]}}],
                "usageMetadata": {
                    "promptTokenCount": 250,
                    "candidatesTokenCount": 42,
                    "thoughtsTokenCount": 18
                }
            }
        ]"#;

        let usage = parse_token_usage(body);
        assert!(usage.is_ok());
        let Ok(data) = usage else { return };
        assert_eq!(data.provider, Provider::Google);
        assert_eq!(data.model, "gemini-2.5-flash");
        assert_eq!(data.input_tokens, 250);
        assert_eq!(data.output_tokens, 42);
        assert_eq!(data.thinking_tokens, 18);
    }

    #[test]
    fn invalid_json_returns_parse_error() {
        let result = parse_usage("not json at all");
        assert!(result.is_err());
        assert!(matches!(result, Err(BudgetError::ParseError(_))));
    }

    #[test]
    fn non_object_json_returns_parse_error() {
        let result = parse_usage("[1, 2, 3]");
        assert!(result.is_err());
        assert!(matches!(result, Err(BudgetError::ParseError(_))));
    }
}

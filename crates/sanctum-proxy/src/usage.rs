//! Usage extraction and budget recording from upstream responses.
//!
//! After forwarding a request to the upstream LLM API, this module parses
//! the response body to extract detailed token usage data (including prompt
//! caching and thinking/reasoning tokens) and records it in the budget tracker.
//! Supports both standard JSON responses and SSE streaming responses.

use sanctum_budget::{
    parse_token_usage_with_format, BudgetTracker, Provider as BudgetProvider, TokenUsage, UsageData,
};
use tracing::warn;

use crate::sse;

/// Attempt to extract detailed [`TokenUsage`] from an upstream JSON response body.
#[must_use]
pub fn extract_token_usage(
    body: &str,
    provider_override: Option<BudgetProvider>,
) -> Option<TokenUsage> {
    extract_token_usage_with_format(body, provider_override, None)
}

/// Attempt to extract detailed [`TokenUsage`] from an upstream JSON response body,
/// honoring an optional explicit API dialect (`"openai"`, `"openai_responses"`,
/// `"anthropic"`, `"google"`).
#[must_use]
pub fn extract_token_usage_with_format(
    body: &str,
    provider_override: Option<BudgetProvider>,
    api_format: Option<&str>,
) -> Option<TokenUsage> {
    match parse_token_usage_with_format(body, api_format) {
        Ok(mut data) => {
            if let Some(p) = provider_override {
                data = data.for_provider(p);
            }
            Some(data)
        }
        Err(e) => {
            warn!(error = %e, "failed to extract usage from upstream response");
            None
        }
    }
}

/// Attempt to extract legacy [`UsageData`] from an upstream response body.
#[must_use]
pub fn extract_usage(body: &str) -> Option<UsageData> {
    extract_token_usage(body, None).map(UsageData::from)
}

/// Extract detailed [`TokenUsage`] from an SSE streaming response body.
#[must_use]
pub fn extract_token_usage_from_sse(
    body: &str,
    provider_override: Option<BudgetProvider>,
) -> Option<TokenUsage> {
    let events = sse::parse_sse_events(body);
    if events.is_empty() {
        return None;
    }
    let data = sse::extract_token_usage_from_events(&events)?;
    Some(if let Some(p) = provider_override {
        data.for_provider(p)
    } else {
        data
    })
}

/// Extract legacy [`UsageData`] from an SSE streaming response body.
#[must_use]
pub fn extract_usage_from_sse(body: &str) -> Option<UsageData> {
    extract_token_usage_from_sse(body, None).map(UsageData::from)
}

/// Record detailed [`TokenUsage`] in the budget tracker if JSON extraction succeeds.
pub fn record_token_usage_if_available(
    tracker: &mut BudgetTracker,
    body: &str,
    provider_override: Option<BudgetProvider>,
) -> Option<TokenUsage> {
    record_token_usage_with_format_if_available(tracker, body, provider_override, None)
}

/// Record detailed [`TokenUsage`] in the budget tracker using an optional explicit dialect.
pub fn record_token_usage_with_format_if_available(
    tracker: &mut BudgetTracker,
    body: &str,
    provider_override: Option<BudgetProvider>,
    api_format: Option<&str>,
) -> Option<TokenUsage> {
    let data = extract_token_usage_with_format(body, provider_override, api_format)?;
    Some(record_detailed_usage(tracker, data))
}

/// Record detailed [`TokenUsage`] from an SSE stream in the budget tracker if extraction succeeds.
pub fn record_sse_token_usage_if_available(
    tracker: &mut BudgetTracker,
    body: &str,
    provider_override: Option<BudgetProvider>,
) -> Option<TokenUsage> {
    let data = extract_token_usage_from_sse(body, provider_override)?;
    Some(record_detailed_usage(tracker, data))
}

pub(crate) fn record_sse_token_usage_with_format_if_available(
    tracker: &mut BudgetTracker,
    body: &str,
    provider_override: Option<BudgetProvider>,
    dialect: Option<&str>,
) -> Option<TokenUsage> {
    let events = sse::parse_sse_events(body);
    let data = sse::extract_token_usage_with_dialect(&events, dialect)?;
    let data = if let Some(p) = provider_override {
        data.for_provider(p)
    } else {
        data
    };
    Some(record_detailed_usage(tracker, data))
}

/// Record usage data in the budget tracker if extraction succeeds.
pub fn record_if_available(tracker: &mut BudgetTracker, body: &str) -> Option<UsageData> {
    record_token_usage_if_available(tracker, body, None).map(UsageData::from)
}

/// Record usage from an SSE streaming response in the budget tracker.
pub fn record_sse_if_available(tracker: &mut BudgetTracker, body: &str) -> Option<UsageData> {
    record_sse_token_usage_if_available(tracker, body, None).map(UsageData::from)
}

/// Log and record a [`TokenUsage`] in the budget tracker.
pub(crate) fn record_detailed_usage(tracker: &mut BudgetTracker, data: TokenUsage) -> TokenUsage {
    let status = tracker.record_token_usage(&data);
    tracing::info!(
        provider = %data.provider,
        model = %data.model,
        input_tokens = data.input_tokens,
        output_tokens = data.output_tokens,
        cache_creation_tokens = data.cache_creation_tokens,
        cache_creation_1h_tokens = data.cache_creation_1h_tokens,
        cache_read_tokens = data.cache_read_tokens,
        thinking_tokens = data.thinking_tokens,
        session_spent = status.session_spent_cents,
        daily_spent = status.daily_spent_cents,
        "recorded usage"
    );
    data
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sanctum_budget::Provider;
    use sanctum_types::config::{BudgetAmount, BudgetConfig};

    fn test_config() -> BudgetConfig {
        BudgetConfig {
            default_session: Some(BudgetAmount { cents: 50_000 }),
            default_daily: Some(BudgetAmount { cents: 200_000 }),
            alert_at_percent: 75,
            ..BudgetConfig::default()
        }
    }

    #[test]
    fn gateway_accounting_preserves_dialect_cache_and_thinking_charges() {
        let anthropic = r#"{"model":"claude-sonnet-4-6","usage":{"input_tokens":100,"output_tokens":20,"cache_read_input_tokens":500}}"#;
        let usage =
            extract_token_usage_with_format(anthropic, Some(Provider::Custom), Some("anthropic"))
                .unwrap();
        assert_eq!((usage.input_tokens, usage.cache_read_tokens), (600, 500));
        let google = r#"{"modelVersion":"gemini-2.5-pro","usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":10,"thoughtsTokenCount":25}}"#;
        let usage = extract_token_usage_with_format(google, Some(Provider::Custom), Some("google"))
            .unwrap();
        assert_eq!((usage.output_tokens, usage.thinking_tokens), (35, 25));
    }

    #[test]
    fn extract_usage_from_openai_response() {
        let body = r#"{
            "id": "chatcmpl-abc123",
            "object": "chat.completion",
            "model": "gpt-4o",
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "total_tokens": 150
            },
            "choices": []
        }"#;
        let data = extract_usage(body).unwrap();
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.input_tokens, 100);
        assert_eq!(data.output_tokens, 50);
    }

    #[test]
    fn extract_usage_from_invalid_and_non_llm_json_returns_none() {
        assert!(extract_usage("not json").is_none());
        assert!(extract_usage(r#"{"status": "ok"}"#).is_none());
    }

    #[test]
    fn record_if_available_updates_tracker() {
        let mut tracker = BudgetTracker::new(&test_config());
        let body = r#"{
            "id": "chatcmpl-abc123",
            "object": "chat.completion",
            "model": "gpt-4o",
            "usage": {
                "prompt_tokens": 1000000,
                "completion_tokens": 500000,
                "total_tokens": 1500000
            },
            "choices": []
        }"#;

        let before = tracker.status(Provider::OpenAI).session_spent_cents;
        let result = record_if_available(&mut tracker, body);
        assert!(result.is_some());
        let after = tracker.status(Provider::OpenAI).session_spent_cents;
        assert!(after > before);
    }

    #[test]
    fn record_with_provider_override_tracks_xai() {
        let mut tracker = BudgetTracker::new(&test_config());
        let body = r#"{
            "model": "grok-4",
            "usage": {
                "prompt_tokens": 1000000,
                "completion_tokens": 0
            }
        }"#;
        let recorded = record_token_usage_if_available(&mut tracker, body, Some(Provider::XAi));
        assert!(recorded.is_some());
        assert_eq!(tracker.status(Provider::XAi).session_spent_cents, 300);
        assert_eq!(tracker.status(Provider::OpenAI).session_spent_cents, 0);
    }

    #[test]
    fn extract_sse_openai_anthropic_google() {
        let openai = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\"usage\":null}\n\n",
            "data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":500,\"completion_tokens\":200,\"total_tokens\":700}}\n\n",
            "data: [DONE]\n\n"
        );
        let data = extract_usage_from_sse(openai).unwrap();
        assert_eq!(data.provider, Provider::OpenAI);
        assert_eq!(data.input_tokens, 500);
        assert_eq!(data.output_tokens, 200);

        let anthropic = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6-20260320\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":0}}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":500}}\n\n"
        );
        let data = extract_usage_from_sse(anthropic).unwrap();
        assert_eq!(data.provider, Provider::Anthropic);
        assert_eq!(data.input_tokens, 1000);
        assert_eq!(data.output_tokens, 500);

        let google = "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[],\"usageMetadata\":{\"promptTokenCount\":800,\"candidatesTokenCount\":400}}\n\n";
        let data = extract_usage_from_sse(google).unwrap();
        assert_eq!(data.provider, Provider::Google);
        assert_eq!(data.input_tokens, 800);
        assert_eq!(data.output_tokens, 400);

        assert!(extract_usage_from_sse("").is_none());
        assert!(extract_usage_from_sse(r#"{"model":"gpt-4o"}"#).is_none());
    }

    #[test]
    fn record_sse_if_available_updates_tracker() {
        let mut tracker = BudgetTracker::new(&test_config());
        let body = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":500000,\"total_tokens\":1500000}}\n\n",
            "data: [DONE]\n\n"
        );
        let before = tracker.status(Provider::OpenAI).session_spent_cents;
        assert!(record_sse_if_available(&mut tracker, body).is_some());
        assert!(tracker.status(Provider::OpenAI).session_spent_cents > before);
    }
}

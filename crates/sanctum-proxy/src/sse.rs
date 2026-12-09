//! Server-Sent Events (SSE) parser, usage extractor, and overlap redactor
//! for LLM streaming responses.
//!
//! # Provider usage formats
//!
//! - **`OpenAI` Chat Completions**: Usage in the final data chunk (before `[DONE]`)
//!   when `stream_options: {"include_usage": true}` is set (`prompt_tokens`,
//!   `completion_tokens`, `prompt_tokens_details.cached_tokens`,
//!   `completion_tokens_details.reasoning_tokens`).
//! - **`OpenAI` Responses API**: Usage in `response.completed` / `response.incomplete`
//!   event (`response.usage.input_tokens`, `output_tokens`, `input_tokens_details.cached_tokens`,
//!   `output_tokens_details.reasoning_tokens`).
//! - **Anthropic**: Usage split across `message_start` (`input_tokens`,
//!   `cache_creation_input_tokens`, `cache_read_input_tokens`) and `message_delta`
//!   (`output_tokens`). Truncated streams that never receive `message_delta` still
//!   preserve `input_tokens` and cache counts.
//! - **Google Gemini**: `usageMetadata` in streaming chunks (`promptTokenCount`,
//!   `candidatesTokenCount`, `thoughtsTokenCount`, `cachedContentTokenCount`).
//!
//! # Sliding-Window Overlap Redaction
//!
//! [`redact_sse_stream`] reassembles streamed text deltas across chunks (and
//! supports incremental sliding-window inspection via [`SseStreamingProcessor`])
//! so credentials split across chunk boundaries (e.g. `sk-pr` + `oj-...`) are
//! caught and redacted without corrupting JSON or SSE framing.

#[cfg(test)]
use sanctum_budget::UsageData;
use sanctum_budget::{Provider as BudgetProvider, TokenUsage};
use std::collections::{HashMap, HashSet, VecDeque};

use sanctum_firewall::redaction::{
    detect_credentials_with_config, redact_credentials, CredentialDetection,
    DEFAULT_ENTROPY_MIN_LENGTH, DEFAULT_ENTROPY_THRESHOLD,
};
use serde_json::Value;

use crate::ProxyError;

/// A parsed SSE event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Optional event type (from `event:` field). `None` for unnamed events.
    pub event_type: Option<String>,
    /// The data payload (from `data:` field). May span multiple `data:` lines
    /// concatenated with newlines per the SSE spec.
    pub data: String,
}

/// Parse an SSE event stream body into individual events.
pub fn parse_sse_events(body: &str) -> Vec<SseEvent> {
    let mut events = Vec::new();
    let mut current_event_type: Option<String> = None;
    let mut current_data_lines: Vec<&str> = Vec::new();

    for line in body.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !current_data_lines.is_empty() {
                let data = current_data_lines.join("\n");
                events.push(SseEvent {
                    event_type: current_event_type.take(),
                    data,
                });
                current_data_lines.clear();
            }
            current_event_type = None;
            continue;
        }

        if line.starts_with(':') {
            continue;
        }

        if let Some(rest) = line.strip_prefix("event:") {
            current_event_type = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("data:") {
            current_data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    if !current_data_lines.is_empty() {
        let data = current_data_lines.join("\n");
        events.push(SseEvent {
            event_type: current_event_type.take(),
            data,
        });
    }

    events
}

/// Extract detailed [`TokenUsage`] (including cache and thinking tokens) from SSE events.
///
/// Detection order:
/// 1. `OpenAI` Responses API (`response.completed` / `response.incomplete`)
/// 2. Anthropic (`message_start` / `message_delta`)
/// 3. Google Gemini (`usageMetadata`)
/// 4. `OpenAI` Chat Completions (`usage` with `prompt_tokens` / `completion_tokens`)
#[must_use]
pub fn extract_token_usage_from_events(events: &[SseEvent]) -> Option<TokenUsage> {
    extract_token_usage_with_dialect(events, None)
}

pub fn extract_token_usage_with_dialect(
    events: &[SseEvent],
    dialect: Option<&str>,
) -> Option<TokenUsage> {
    match dialect {
        Some("anthropic") => return try_anthropic_sse(events),
        Some("google") => return try_google_sse(events),
        Some("openai_responses") => return try_openai_responses_sse(events),
        Some("openai") => {
            return try_openai_chat_sse(events).or_else(|| try_openai_responses_sse(events))
        }
        _ => {}
    }
    if let Some(usage) = try_openai_responses_sse(events) {
        return Some(usage);
    }
    if let Some(usage) = try_anthropic_sse(events) {
        return Some(usage);
    }
    if let Some(usage) = try_google_sse(events) {
        return Some(usage);
    }
    try_openai_chat_sse(events)
}

/// Extract backward-compatible [`UsageData`] from SSE events.
#[cfg(test)]
#[must_use]
pub fn extract_usage_from_events(events: &[SseEvent]) -> Option<UsageData> {
    extract_token_usage_from_events(events).map(UsageData::from)
}

/// Extract usage from `OpenAI` Responses API SSE events (`response.completed`, `response.incomplete`).
fn try_openai_responses_sse(events: &[SseEvent]) -> Option<TokenUsage> {
    for event in events.iter().rev() {
        if event.data == "[DONE]" {
            continue;
        }
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&event.data) else {
            continue;
        };

        let event_type = json
            .get("type")
            .and_then(serde_json::Value::as_str)
            .or(event.event_type.as_deref());

        let is_responses_event = event_type.is_some_and(|t| t.starts_with("response."));
        if !is_responses_event {
            continue;
        }

        let response = json.get("response").unwrap_or(&json);
        let Some(usage) = response.get("usage").filter(|u| !u.is_null()) else {
            continue;
        };

        let Some(input_tokens) = usage
            .get("input_tokens")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };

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

        let model = response
            .get("model")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_owned();

        return Some(TokenUsage {
            provider: BudgetProvider::OpenAI,
            model,
            input_tokens,
            output_tokens,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens,
            thinking_tokens,
        });
    }

    None
}

/// Extract usage from `OpenAI` Chat Completions SSE events.
fn try_openai_chat_sse(events: &[SseEvent]) -> Option<TokenUsage> {
    for event in events.iter().rev() {
        if event.data == "[DONE]" {
            continue;
        }

        let Ok(json) = serde_json::from_str::<serde_json::Value>(&event.data) else {
            continue;
        };

        let Some(obj) = json.as_object() else {
            continue;
        };

        let Some(usage) = obj.get("usage").filter(|u| !u.is_null()) else {
            continue;
        };

        let model = obj
            .get("model")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_string();

        let Some(input_tokens) = usage
            .get("prompt_tokens")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };
        let Some(output_tokens) = usage
            .get("completion_tokens")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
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

        return Some(TokenUsage {
            provider: BudgetProvider::OpenAI,
            model,
            input_tokens,
            output_tokens,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens,
            thinking_tokens,
        });
    }

    None
}

/// Extract usage from Anthropic-format SSE events.
///
/// Preserves `input_tokens`, `cache_creation_input_tokens`, and
/// `cache_read_input_tokens` from `message_start` even if the stream is
/// truncated before `message_delta` arrives.
#[allow(clippy::too_many_lines)]
fn try_anthropic_sse(events: &[SseEvent]) -> Option<TokenUsage> {
    let mut input_tokens: Option<u64> = None;
    let mut output_tokens: Option<u64> = None;
    let mut cache_creation_tokens: u64 = 0;
    let mut cache_creation_1h_tokens: u64 = 0;
    let mut cache_read_tokens: u64 = 0;
    let mut model: Option<String> = None;

    for event in events {
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&event.data) else {
            continue;
        };

        let event_type = json
            .get("type")
            .and_then(serde_json::Value::as_str)
            .or(event.event_type.as_deref());

        match event_type {
            Some("message_start") => {
                if let Some(msg) = json.get("message") {
                    if model.is_none() {
                        model = msg
                            .get("model")
                            .and_then(serde_json::Value::as_str)
                            .map(String::from);
                    }
                    if let Some(usage) = msg.get("usage") {
                        if let Some(inp) = usage
                            .get("input_tokens")
                            .and_then(serde_json::Value::as_u64)
                        {
                            input_tokens = Some(inp);
                        }
                        if let Some(out) = usage
                            .get("output_tokens")
                            .and_then(serde_json::Value::as_u64)
                        {
                            output_tokens = Some(output_tokens.map_or(out, |cur| cur.max(out)));
                        }
                        if let Some(c1h) = usage
                            .get("cache_creation")
                            .and_then(|c| c.get("ephemeral_1h_input_tokens"))
                            .and_then(serde_json::Value::as_u64)
                        {
                            cache_creation_1h_tokens = c1h;
                        }
                        if let Some(c5m) = usage
                            .get("cache_creation")
                            .and_then(|c| c.get("ephemeral_5m_input_tokens"))
                            .and_then(serde_json::Value::as_u64)
                        {
                            cache_creation_tokens = c5m;
                        } else if let Some(cc) = usage
                            .get("cache_creation_input_tokens")
                            .and_then(serde_json::Value::as_u64)
                        {
                            cache_creation_tokens = cc.saturating_sub(cache_creation_1h_tokens);
                        }
                        if let Some(cr) = usage
                            .get("cache_read_input_tokens")
                            .and_then(serde_json::Value::as_u64)
                        {
                            cache_read_tokens = cr;
                        }
                    }
                }
            }
            Some("message_delta") => {
                if let Some(usage) = json.get("usage") {
                    if let Some(out) = usage
                        .get("output_tokens")
                        .and_then(serde_json::Value::as_u64)
                    {
                        output_tokens = Some(out);
                    }
                    if let Some(inp) = usage
                        .get("input_tokens")
                        .and_then(serde_json::Value::as_u64)
                    {
                        input_tokens = Some(inp);
                    }
                    if let Some(c1h) = usage
                        .get("cache_creation")
                        .and_then(|c| c.get("ephemeral_1h_input_tokens"))
                        .and_then(serde_json::Value::as_u64)
                    {
                        cache_creation_1h_tokens = c1h;
                    }
                    if let Some(c5m) = usage
                        .get("cache_creation")
                        .and_then(|c| c.get("ephemeral_5m_input_tokens"))
                        .and_then(serde_json::Value::as_u64)
                    {
                        cache_creation_tokens = c5m;
                    } else if let Some(cc) = usage
                        .get("cache_creation_input_tokens")
                        .and_then(serde_json::Value::as_u64)
                    {
                        cache_creation_tokens = cc.saturating_sub(cache_creation_1h_tokens);
                    }
                    if let Some(cr) = usage
                        .get("cache_read_input_tokens")
                        .and_then(serde_json::Value::as_u64)
                    {
                        cache_read_tokens = cr;
                    }
                }
            }
            _ => {}
        }
    }

    // Return usage even on truncated streams as long as `message_start` gave us input/cache tokens.
    let has_usage = input_tokens.is_some()
        || output_tokens.is_some()
        || cache_creation_tokens > 0
        || cache_creation_1h_tokens > 0
        || cache_read_tokens > 0;
    if !has_usage {
        return None;
    }

    Some(TokenUsage {
        provider: BudgetProvider::Anthropic,
        model: model.unwrap_or_else(|| "unknown".to_string()),
        input_tokens: input_tokens.unwrap_or(0),
        output_tokens: output_tokens.unwrap_or(0),
        cache_creation_tokens,
        cache_creation_1h_tokens,
        cache_read_tokens,
        thinking_tokens: 0,
    })
}

/// Extract usage from Google Gemini-format SSE events.
fn try_google_sse(events: &[SseEvent]) -> Option<TokenUsage> {
    let fallback_model = events
        .iter()
        .find_map(|ev| {
            serde_json::from_str::<serde_json::Value>(&ev.data)
                .ok()
                .and_then(|v| {
                    v.get("modelVersion")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
        })
        .unwrap_or_else(|| "unknown".to_owned());

    for event in events.iter().rev() {
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&event.data) else {
            continue;
        };

        let Some(obj) = json.as_object() else {
            continue;
        };

        let Some(usage_metadata) = obj.get("usageMetadata") else {
            continue;
        };

        let model = obj
            .get("modelVersion")
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| fallback_model.clone(), str::to_owned);

        let Some(input_tokens) = usage_metadata
            .get("promptTokenCount")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };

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

        return Some(TokenUsage {
            provider: BudgetProvider::Google,
            model,
            input_tokens,
            output_tokens,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens,
            thinking_tokens,
        });
    }

    None
}

// ============================================================================
// Sliding-Window Overlap Redaction for Streaming SSE Responses
// ============================================================================

// Bound both the undecoded frame and the ordered queue waiting for complete tokens.
// Reaching either limit aborts the response before uninspected bytes are delivered.
const MAX_PENDING_BYTES: usize = 2 * 1024 * 1024;
const MAX_PENDING_FRAMES: usize = 1024;

#[derive(Default)]
struct DeltaChannel {
    structured_arguments: bool,
    text: String,
    fragments: Vec<Fragment>,
}

struct Fragment {
    frame: usize,
    pointer: String,
    start: usize,
    end: usize,
}

struct PendingFrame {
    modified: bool,
    wire_len: usize,
    fields: Vec<String>,
    data: Option<String>,
    json: Option<Value>,
}

// A choice index is stable across events even when only that choice is present.
// The JSON pointer locates its actual position in this particular event.
fn visit_deltas(json: &Value, mut visit: impl FnMut(String, String, &str)) {
    if let Some(choices) = json["choices"].as_array() {
        for (i, choice) in choices.iter().enumerate() {
            let choice_id = choice["index"].as_u64().unwrap_or(i as u64);
            if let Some(text) = choice["text"].as_str() {
                visit(
                    format!("choice/{choice_id}/text"),
                    format!("/choices/{i}/text"),
                    text,
                );
            }
            let delta = &choice["delta"];
            for field in ["content", "reasoning_content", "refusal"] {
                if let Some(text) = delta[field].as_str() {
                    visit(
                        format!("choice/{choice_id}/{field}"),
                        format!("/choices/{i}/delta/{field}"),
                        text,
                    );
                }
            }
            if let Some(calls) = delta["tool_calls"].as_array() {
                for (j, call) in calls.iter().enumerate() {
                    if let Some(text) = call["function"]["arguments"].as_str() {
                        let call_id = call["index"].as_u64().unwrap_or(j as u64);
                        visit(
                            format!("choice/{choice_id}/tool/{call_id}"),
                            format!("/choices/{i}/delta/tool_calls/{j}/function/arguments"),
                            text,
                        );
                    }
                }
            }
            if let Some(text) = delta["function_call"]["arguments"].as_str() {
                visit(
                    format!("choice/{choice_id}/function"),
                    format!("/choices/{i}/delta/function_call/arguments"),
                    text,
                );
            }
        }
    }
    if let Some(text) = json["delta"].as_str() {
        let event = json["type"].as_str().unwrap_or("");
        let output = json["output_index"].as_u64().unwrap_or(0);
        let part = json["content_index"].as_u64().unwrap_or(0);
        visit(
            format!("response/{event}/{output}/{part}/"),
            "/delta".to_owned(),
            text,
        );
    } else {
        let block = json["index"].as_u64().unwrap_or(0);
        for field in ["text", "thinking", "partial_json"] {
            if let Some(text) = json["delta"][field].as_str() {
                visit(
                    format!("block/{block}/{field}"),
                    format!("/delta/{field}"),
                    text,
                );
            }
        }
    }
    if let Some(candidates) = json["candidates"].as_array() {
        for (i, candidate) in candidates.iter().enumerate() {
            let candidate_id = candidate["index"].as_u64().unwrap_or(i as u64);
            if let Some(parts) = candidate["content"]["parts"].as_array() {
                for (j, part) in parts.iter().enumerate() {
                    if let Some(text) = part["text"].as_str() {
                        visit(
                            format!("candidate/{candidate_id}/{j}"),
                            format!("/candidates/{i}/content/parts/{j}/text"),
                            text,
                        );
                    }
                }
            }
        }
    }
}

/// Redact a buffered SSE response using the same framing and limits as the live transport.
pub fn redact_sse_stream(
    body: &str,
    processor: &mut SseStreamingProcessor,
) -> Result<(String, usize), ProxyError> {
    let mut output = processor.push_bytes(body.as_bytes())?;
    output.extend(processor.finish()?);
    if processor.total_redactions() == 0 && processor.frame.is_empty() {
        Ok((body.to_owned(), 0))
    } else {
        Ok((
            String::from_utf8(output)
                .map_err(|_| ProxyError::Upstream("invalid SSE output encoding".into()))?,
            processor.total_redactions(),
        ))
    }
}

/// Some providers send cumulative counts before their terminal usage event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UsageEnd {
    Interim,
    AtDone,
    AtEof,
    Final,
}

#[derive(Debug)]
struct UsageReport {
    usage: TokenUsage,
    end: UsageEnd,
}

/// Incremental usage accumulator for streaming SSE responses.
///
/// Tracks usage across `OpenAI` Chat Completions, `OpenAI` Responses API, Anthropic
/// Messages API (including 5m and 1h cache writes and partial/cancelled streams),
/// and Google Gemini streams without needing to retain the entire response body.
#[derive(Debug, Default)]
struct StreamingUsageAccumulator {
    openai_responses: Option<UsageReport>,
    openai_chat: Option<UsageReport>,
    google: Option<UsageReport>,
    google_model: Option<String>,
    anthropic_model: Option<String>,
    anthropic_input: Option<u64>,
    anthropic_output: Option<u64>,
    anthropic_cache_5m: u64,
    anthropic_cache_1h: u64,
    anthropic_cache_read: u64,
    anthropic_saw_final_output: bool,
}

impl StreamingUsageAccumulator {
    fn observe(&mut self, event: &SseEvent, json: &Value) {
        // 1. OpenAI Responses API
        let event_type = json
            .get("type")
            .and_then(serde_json::Value::as_str)
            .or(event.event_type.as_deref());
        if event_type.is_some_and(|t| t.starts_with("response.")) {
            if let Some(usage) = try_openai_responses_sse(std::slice::from_ref(event)) {
                let terminal = matches!(
                    event_type,
                    Some("response.completed" | "response.incomplete" | "response.failed")
                );
                let response = json.get("response").unwrap_or(json);
                let end = if terminal && response["usage"]["output_tokens"].as_u64().is_some() {
                    UsageEnd::Final
                } else {
                    UsageEnd::Interim
                };
                self.openai_responses = Some(UsageReport { usage, end });
                return;
            }
        }

        // 2. Anthropic `message_start` / `message_delta`
        match event_type {
            Some("message_start") => {
                if let Some(msg) = json.get("message") {
                    if self.anthropic_model.is_none() {
                        self.anthropic_model = msg
                            .get("model")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned);
                    }
                    if let Some(usage) = msg.get("usage") {
                        self.observe_anthropic_usage(usage, true);
                    }
                }
                return;
            }
            Some("message_delta") => {
                if let Some(usage) = json.get("usage") {
                    if usage
                        .get("output_tokens")
                        .and_then(serde_json::Value::as_u64)
                        .is_some()
                    {
                        self.anthropic_saw_final_output = true;
                    }
                    self.observe_anthropic_usage(usage, false);
                }
                return;
            }
            _ => {}
        }

        // 3. Google Gemini `usageMetadata`
        if let Some(model) = json.get("modelVersion").and_then(serde_json::Value::as_str) {
            self.google_model = Some(model.to_owned());
        }
        if json.get("candidates").is_some() {
            if let Some(report) = &mut self.google {
                report.end = UsageEnd::Interim;
            }
        }
        if let Some(mut usage) = json
            .get("usageMetadata")
            .and_then(|_| try_google_sse(std::slice::from_ref(event)))
        {
            if usage.model == "unknown" {
                if let Some(ref model) = self.google_model {
                    usage.model.clone_from(model);
                }
            }
            let terminal = json["candidates"]
                .as_array()
                .is_none_or(|candidates| candidates.iter().all(|c| c["finishReason"].is_string()));
            let end = if terminal {
                UsageEnd::AtEof
            } else {
                UsageEnd::Interim
            };
            self.google = Some(UsageReport { usage, end });
            return;
        }

        // 4. OpenAI Chat Completions `usage`
        if json.get("choices").is_some() {
            if let Some(report) = &mut self.openai_chat {
                report.end = UsageEnd::Interim;
            }
        }
        if let Some(usage) = json
            .get("usage")
            .filter(|u| !u.is_null())
            .and_then(|_| try_openai_chat_sse(std::slice::from_ref(event)))
        {
            // OpenAI's include_usage terminal frame has an empty choices array.
            // Some compatible APIs attach cumulative usage to generation frames.
            let end = match json["choices"].as_array() {
                Some(choices) if choices.is_empty() => UsageEnd::Final,
                Some(choices) if choices.iter().all(|c| c["finish_reason"].is_string()) => {
                    UsageEnd::AtEof
                }
                _ => UsageEnd::AtDone,
            };
            self.openai_chat = Some(UsageReport { usage, end });
        }
    }

    fn observe_anthropic_usage(&mut self, usage: &serde_json::Value, take_max_output: bool) {
        if let Some(inp) = usage
            .get("input_tokens")
            .and_then(serde_json::Value::as_u64)
        {
            self.anthropic_input = Some(inp);
        }
        if let Some(out) = usage
            .get("output_tokens")
            .and_then(serde_json::Value::as_u64)
        {
            self.anthropic_output = Some(if take_max_output {
                self.anthropic_output.map_or(out, |cur| cur.max(out))
            } else {
                out
            });
        }
        if let Some(c1h) = usage
            .get("cache_creation")
            .and_then(|c| c.get("ephemeral_1h_input_tokens"))
            .and_then(serde_json::Value::as_u64)
        {
            self.anthropic_cache_1h = c1h;
        }
        if let Some(c5m) = usage
            .get("cache_creation")
            .and_then(|c| c.get("ephemeral_5m_input_tokens"))
            .and_then(serde_json::Value::as_u64)
        {
            self.anthropic_cache_5m = c5m;
        } else if let Some(cc) = usage
            .get("cache_creation_input_tokens")
            .and_then(serde_json::Value::as_u64)
        {
            self.anthropic_cache_5m = cc.saturating_sub(self.anthropic_cache_1h);
        }
        if let Some(cr) = usage
            .get("cache_read_input_tokens")
            .and_then(serde_json::Value::as_u64)
        {
            self.anthropic_cache_read = cr;
        }
    }

    fn current_report(&self, dialect: Option<&str>) -> Option<(TokenUsage, UsageEnd)> {
        let anthropic = || {
            let has_usage = self.anthropic_input.is_some()
                || self.anthropic_output.is_some()
                || self.anthropic_cache_5m > 0
                || self.anthropic_cache_1h > 0
                || self.anthropic_cache_read > 0;
            has_usage.then(|| {
                (
                    TokenUsage {
                        provider: BudgetProvider::Anthropic,
                        model: self
                            .anthropic_model
                            .clone()
                            .unwrap_or_else(|| "unknown".to_owned()),
                        input_tokens: self.anthropic_input.unwrap_or(0),
                        output_tokens: self.anthropic_output.unwrap_or(0),
                        cache_creation_tokens: self.anthropic_cache_5m,
                        cache_creation_1h_tokens: self.anthropic_cache_1h,
                        cache_read_tokens: self.anthropic_cache_read,
                        thinking_tokens: 0,
                    },
                    if self.anthropic_saw_final_output {
                        UsageEnd::Final
                    } else {
                        UsageEnd::Interim
                    },
                )
            })
        };
        let report = |value: &Option<UsageReport>| value.as_ref().map(|r| (r.usage.clone(), r.end));
        match dialect {
            Some("anthropic") => anthropic(),
            Some("google") => report(&self.google),
            Some("openai_responses") => report(&self.openai_responses),
            Some("openai") => report(&self.openai_chat).or_else(|| report(&self.openai_responses)),
            _ => report(&self.openai_responses)
                .or_else(anthropic)
                .or_else(|| report(&self.google))
                .or_else(|| report(&self.openai_chat)),
        }
    }
}

/// Counts in the original wire dialect, before mapping them to a billing provider.
pub struct StreamUsageReport {
    pub usage: TokenUsage,
    pub reported_input: bool,
    pub final_output: bool,
}

/// Incrementally inspect independent provider delta channels while preserving SSE frame order.
#[derive(Default)]
pub struct SseStreamingProcessor {
    frame: Vec<u8>,
    after_cr: bool,
    pending_bytes: usize,
    first_frame: usize,
    pending: VecDeque<PendingFrame>,
    channels: HashMap<String, DeltaChannel>,
    usage: StreamingUsageAccumulator,
    total_redactions: usize,
    observed_delta_bytes: u64,
}

impl SseStreamingProcessor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn total_redactions(&self) -> usize {
        self.total_redactions
    }

    /// Total bytes of assistant text, reasoning, or tool-argument deltas observed
    /// across SSE frames so far (used for conservative spend reconciliation when
    /// a stream terminates before the provider's final usage frame).
    #[must_use]
    pub const fn observed_delta_bytes(&self) -> u64 {
        self.observed_delta_bytes
    }

    /// Preserve the distinction between absent counts and a provider-reported zero.
    pub(crate) fn usage_report(
        &self,
        dialect: Option<&str>,
        upstream_eof: bool,
    ) -> Option<StreamUsageReport> {
        let (usage, end) = self.usage.current_report(dialect)?;
        // The other dialect parsers require an explicit input count.
        let reported_input =
            usage.provider != BudgetProvider::Anthropic || self.usage.anthropic_input.is_some();
        Some(StreamUsageReport {
            usage,
            reported_input,
            final_output: end == UsageEnd::Final || (end == UsageEnd::AtEof && upstream_eof),
        })
    }

    /// Accept LF, CRLF and CR, including a CRLF split across network reads. Each byte
    /// is inspected once and an oversized frame is never converted to a partial event.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<u8>, ProxyError> {
        let mut out = Vec::new();
        for &byte in chunk {
            if std::mem::take(&mut self.after_cr) && byte == b'\n' {
                continue;
            }
            self.after_cr = byte == b'\r';
            self.frame.push(if self.after_cr { b'\n' } else { byte });
            if self.frame.len() > MAX_PENDING_BYTES {
                return Err(inspection_limit());
            }
            if self.frame.ends_with(b"\n\n") {
                let bytes = std::mem::take(&mut self.frame);
                let frame = std::str::from_utf8(&bytes[..bytes.len() - 2]).map_err(|_| {
                    ProxyError::Upstream("invalid UTF-8 in upstream SSE frame".to_owned())
                })?;
                self.process_frame(frame, &mut out)?;
            }
        }
        Ok(out)
    }

    /// SSE discards a trailing frame without a dispatching blank line at EOF.
    pub fn finish(&mut self) -> Result<Vec<u8>, ProxyError> {
        let mut out = Vec::new();
        self.close_channels(|_| true)?;
        self.emit_ready(&mut out);
        Ok(out)
    }

    fn process_frame(&mut self, frame: &str, out: &mut Vec<u8>) -> Result<(), ProxyError> {
        self.pending_bytes += frame.len() + 2;
        if self.pending_bytes > MAX_PENDING_BYTES || self.pending.len() >= MAX_PENDING_FRAMES {
            return Err(inspection_limit());
        }
        let mut fields = Vec::new();
        let mut event_type = None;
        let mut data_lines = Vec::new();
        for line in frame.lines() {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            if name == "data" {
                data_lines.push(value);
            } else if !line.is_empty() {
                if name == "event" {
                    event_type = Some(value.to_owned());
                }
                let (safe, hits) = redact_credentials(value);
                self.total_redactions += hits.len();
                fields.push(if hits.is_empty() {
                    line.to_owned()
                } else {
                    format!("{name}: {safe}")
                });
            }
        }
        let data = (!data_lines.is_empty()).then(|| data_lines.join("\n"));
        let mut json = data
            .as_deref()
            .and_then(|value| serde_json::from_str::<Value>(value).ok());
        let mut complete = Vec::new();
        let modified = if let Some(ref mut json) = json {
            let event = SseEvent {
                event_type,
                data: data.as_deref().unwrap_or_default().to_owned(),
            };
            self.usage.observe(&event, json);
            self.queue_deltas(json, &mut complete)
        } else {
            false
        };
        let closed_prefixes = json
            .as_ref()
            .map(closed_channel_prefixes)
            .unwrap_or_default();
        let done = data.as_deref() == Some("[DONE]");
        if done {
            if let Some(report) = &mut self.usage.openai_chat {
                if matches!(report.end, UsageEnd::AtEof | UsageEnd::AtDone) {
                    report.end = UsageEnd::Final;
                }
            }
        }
        self.pending.push_back(PendingFrame {
            modified,
            wire_len: frame.len() + 2,
            fields,
            data,
            json,
        });
        for channel in complete {
            if self.channels.get(&channel).is_some_and(|lane| {
                lane.text.ends_with(char::is_whitespace) && safe_at_space(&lane.text)
            }) {
                self.close_text_channel(&channel);
            }
        }
        if done || !closed_prefixes.is_empty() {
            self.close_channels(|name| {
                done || closed_prefixes
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            })?;
        }
        self.emit_ready(out);
        Ok(())
    }

    // Hold JSON-encoded arguments until the tool call closes. Lexical word breaks
    // inside serialized JSON do not establish boundaries between its decoded fields.
    fn queue_deltas(&mut self, json: &mut Value, complete: &mut Vec<String>) -> bool {
        let frame_index = self.first_frame + self.pending.len();
        let mut pointers = Vec::new();
        visit_deltas(json, |channel, pointer, text| {
            if text.is_empty() {
                return;
            }
            self.observed_delta_bytes = self.observed_delta_bytes.saturating_add(text.len() as u64);
            let structured = pointer.ends_with("/arguments")
                || pointer == "/delta/partial_json"
                || (pointer == "/delta"
                    && json["type"] == "response.function_call_arguments.delta");
            if !structured
                && text.starts_with(char::is_whitespace)
                && self.channels.get(&channel).is_some_and(|lane| {
                    lane.fragments
                        .last()
                        .is_some_and(|last| last.frame < frame_index)
                        && safe_at_space(&lane.text)
                })
            {
                self.close_text_channel(&channel);
            }
            let lane = self.channels.entry(channel.clone()).or_default();
            lane.structured_arguments = structured;
            let start = lane.text.len();
            lane.text.push_str(text);
            pointers.push(pointer.clone());
            lane.fragments.push(Fragment {
                frame: frame_index,
                pointer,
                start,
                end: lane.text.len(),
            });
            if !structured && text.ends_with(char::is_whitespace) && safe_at_space(&lane.text) {
                complete.push(channel);
            }
        });

        // Each delta will be inspected after reassembly. Mask those leaves while
        // scanning metadata so an incomplete JSON argument is never rewritten as prose.
        let saved: Vec<_> = pointers
            .into_iter()
            .filter_map(|path| json.pointer_mut(&path).map(|v| (path, v.take())))
            .collect();
        let before = self.total_redactions;
        scrub_json(json, &mut self.total_redactions);
        for (path, value) in saved {
            if let Some(slot) = json.pointer_mut(&path) {
                *slot = value;
            }
        }
        self.total_redactions != before
    }

    fn close_channels(&mut self, matching: impl Fn(&str) -> bool) -> Result<(), ProxyError> {
        let names: Vec<_> = self
            .channels
            .keys()
            .filter(|name| matching(name))
            .cloned()
            .collect();
        for name in names {
            if self
                .channels
                .get(&name)
                .is_some_and(|lane| lane.structured_arguments)
            {
                if let Some(channel) = self.channels.remove(&name) {
                    self.redact_arguments(channel)?;
                }
            } else {
                self.close_text_channel(&name);
            }
        }
        Ok(())
    }

    fn redact_arguments(&mut self, channel: DeltaChannel) -> Result<(), ProxyError> {
        let mut document: Value = serde_json::from_str(&channel.text).map_err(|_| {
            ProxyError::Upstream("incomplete or invalid streamed tool argument JSON".to_owned())
        })?;
        let before = self.total_redactions;
        scrub_json(&mut document, &mut self.total_redactions);
        if before == self.total_redactions {
            return Ok(());
        }

        // Put one complete sanitized document in the first argument delta and retain
        // every later frame and its metadata. Clients concatenate these strings.
        let mut sanitized = document.to_string();
        for fragment in channel.fragments {
            let frame = &mut self.pending[fragment.frame - self.first_frame];
            if let Some(value) = frame
                .json
                .as_mut()
                .and_then(|v| v.pointer_mut(&fragment.pointer))
            {
                *value = Value::String(std::mem::take(&mut sanitized));
                frame.modified = true;
            }
        }
        Ok(())
    }

    fn close_text_channel(&mut self, name: &str) {
        if let Some(channel) = self.channels.remove(name) {
            let matches = credential_ranges(&channel.text);
            self.total_redactions += matches.len();
            let mut matches = matches.as_slice();
            for fragment in channel.fragments {
                while matches.first().is_some_and(|hit| hit.end <= fragment.start) {
                    matches = &matches[1..];
                }
                if matches.first().is_none_or(|hit| hit.start >= fragment.end) {
                    continue;
                }
                let mut replacement = String::new();
                let mut cursor = fragment.start;
                for hit in matches.iter().take_while(|hit| hit.start < fragment.end) {
                    if cursor < hit.start {
                        replacement.push_str(&channel.text[cursor..hit.start]);
                    }
                    if hit.start >= fragment.start {
                        replacement.push_str(&hit.replacement);
                    }
                    cursor = hit.end.min(fragment.end);
                }
                replacement.push_str(&channel.text[cursor..fragment.end]);
                let frame = &mut self.pending[fragment.frame - self.first_frame];
                if let Some(value) = frame
                    .json
                    .as_mut()
                    .and_then(|v| v.pointer_mut(&fragment.pointer))
                {
                    *value = Value::String(replacement);
                    frame.modified = true;
                }
            }
        }
    }

    fn emit_ready(&mut self, out: &mut Vec<u8>) {
        let first_held = self
            .channels
            .values()
            .filter_map(|lane| lane.fragments.first())
            .map(|f| f.frame)
            .min()
            .unwrap_or(self.first_frame + self.pending.len());
        let ready = first_held - self.first_frame;
        self.first_frame = first_held;
        for frame in self.pending.drain(..ready) {
            self.pending_bytes -= frame.wire_len;
            for field in frame.fields {
                out.extend_from_slice(field.as_bytes());
                out.push(b'\n');
            }
            let data = if let Some(json) = frame.json {
                if frame.modified {
                    Some(json.to_string())
                } else {
                    frame.data
                }
            } else {
                frame
                    .data
                    .map(|s| scrub_string(&s, &mut self.total_redactions))
            };
            if let Some(data) = data {
                for line in data.split('\n') {
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(line.as_bytes());
                    out.push(b'\n');
                }
            }
            out.push(b'\n');
        }
    }
}

fn closed_channel_prefixes(json: &Value) -> Vec<String> {
    let mut closed_prefixes = Vec::new();
    if json["type"] == "content_block_stop" {
        closed_prefixes.push(format!("block/{}/", json["index"].as_u64().unwrap_or(0)));
    }
    for (field, prefix, finish) in [
        ("choices", "choice", "finish_reason"),
        ("candidates", "candidate", "finishReason"),
    ] {
        if let Some(items) = json[field].as_array() {
            for (i, item) in items.iter().enumerate() {
                if item[finish].is_string() {
                    let index = item["index"].as_u64().unwrap_or(i as u64);
                    closed_prefixes.push(format!("{prefix}/{index}/"));
                }
            }
        }
    }
    if let Some(event) = json["type"]
        .as_str()
        .and_then(|kind| kind.strip_suffix(".done"))
    {
        let output = json["output_index"].as_u64().unwrap_or(0);
        let part = json["content_index"].as_u64().unwrap_or(0);
        closed_prefixes.push(format!("response/{event}.delta/{output}/{part}/"));
    }
    closed_prefixes
}

fn inspection_limit() -> ProxyError {
    ProxyError::PayloadTooLarge {
        reason: "SSE event or pending credential inspection exceeded the proxy limit".to_owned(),
    }
}

struct CredentialRange {
    start: usize,
    end: usize,
    replacement: String,
}

fn credential_ranges(text: &str) -> Vec<CredentialRange> {
    // Streamed text can carry only the auth scheme and token, without a header name.
    static BEARER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\b(?i:Bearer) [A-Za-z0-9_\-.+/=]{20,}")
            .unwrap_or_else(|_| std::process::abort())
    });
    let mut hits = detect_credentials_with_config(
        text,
        DEFAULT_ENTROPY_THRESHOLD,
        DEFAULT_ENTROPY_MIN_LENGTH,
        &HashSet::new(),
    );
    hits.extend(BEARER.find_iter(text).map(|found| CredentialDetection {
        credential_type: "Bearer Token".to_owned(),
        matched_text: found.as_str().to_owned(),
        start: found.start(),
        end: found.end(),
    }));
    hits.sort_by_key(|hit| hit.start);
    let mut end = 0;
    let mut ranges = Vec::new();
    for hit in hits {
        if hit.start < end {
            continue;
        }
        end = hit.end;
        if hit.matched_text.starts_with("-----BEGIN ") {
            let footer = hit.matched_text.replacen("-----BEGIN ", "-----END ", 1);
            end = text[end..]
                .find(&footer)
                .map_or(text.len(), |i| end + i + footer.len());
        }
        let hash = sanctum_firewall::allowlist::hash_value(&text[hit.start..end]);
        ranges.push(CredentialRange {
            start: hit.start,
            end,
            replacement: format!("[REDACTED:{}:{}]", hit.credential_type, &hash[..4]),
        });
    }
    ranges
}

fn scrub_string(text: &str, count: &mut usize) -> String {
    let mut value = text.to_owned();
    let hits = credential_ranges(text);
    *count += hits.len();
    for hit in hits.iter().rev() {
        value.replace_range(hit.start..hit.end, &hit.replacement);
    }
    value
}

// Redact decoded string values, never raw serialized JSON punctuation.
fn scrub_json(json: &mut Value, count: &mut usize) {
    match json {
        Value::String(s) => *s = scrub_string(s, count),
        Value::Object(map) => {
            for (name, value) in map {
                // Some credentials have no recognizable prefix of their own. Keep key
                // context for detection while changing only the decoded JSON value.
                if name.eq_ignore_ascii_case("aws_secret_access_key") {
                    if let Value::String(text) = value {
                        const PREFIX: &str = "aws_secret_access_key=";
                        if let Some(hit) = credential_ranges(&format!("{PREFIX}{text}"))
                            .into_iter()
                            .find(|hit| hit.start == 0 && hit.end > PREFIX.len())
                        {
                            text.replace_range(..hit.end - PREFIX.len(), &hit.replacement);
                            *count += 1;
                        }
                    }
                }
                // Responses API completion frames can repeat the full serialized arguments.
                if name == "arguments" {
                    if let Some(mut inner) = value
                        .as_str()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    {
                        let before = *count;
                        scrub_json(&mut inner, count);
                        if *count != before {
                            *value = Value::String(inner.to_string());
                        }
                        continue;
                    }
                }
                scrub_json(value, count);
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_json(item, count);
            }
        }
        _ => {}
    }
}

// Whitespace terminates single-token patterns. Retain multi-word header contexts until
// their value is complete, and hold a PEM block through its matching full footer.
fn safe_at_space(text: &str) -> bool {
    if let Some((_, tail)) = text.rsplit_once("-----BEGIN") {
        let Some((label, rest)) = tail.split_once("-----") else {
            return false;
        };
        if !rest.contains(&format!("-----END{label}-----")) {
            return false;
        }
    }
    let trimmed =
        text.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\''));
    !["authorization", "aws_secret_access_key", "bearer"]
        .iter()
        .any(|suffix| {
            trimmed
                .get(trimmed.len().saturating_sub(suffix.len())..)
                .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use sanctum_budget::Provider;

    // ---- SSE parser tests ----

    #[test]
    fn parse_empty_body() {
        assert!(parse_sse_events("").is_empty());
    }

    #[test]
    fn parse_single_data_event() {
        let events = parse_sse_events("data: hello world\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "hello world");
        assert_eq!(events[0].event_type, None);
    }

    #[test]
    fn parse_event_with_type() {
        let body = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n";
        let events = parse_sse_events(body);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type.as_deref(), Some("message_start"));
        assert_eq!(events[0].data, "{\"type\":\"message_start\"}");
    }

    #[test]
    fn parse_multiple_events() {
        let events = parse_sse_events("data: first\n\ndata: second\n\ndata: third\n\n");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].data, "first");
        assert_eq!(events[1].data, "second");
        assert_eq!(events[2].data, "third");
    }

    #[test]
    fn parse_multi_line_data() {
        let events = parse_sse_events("data: line1\ndata: line2\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "line1\nline2");
    }

    #[test]
    fn parse_comments_ignored() {
        let events = parse_sse_events(": this is a comment\ndata: hello\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "hello");
    }

    #[test]
    fn parse_done_and_trailing_events() {
        let events = parse_sse_events("data: {\"content\":\"hi\"}\n\ndata: [DONE]\n\n");
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].data, "[DONE]");

        let trailing = parse_sse_events("data: trailing");
        assert_eq!(trailing.len(), 1);
        assert_eq!(trailing[0].data, "trailing");
    }

    #[test]
    fn parse_data_preserves_extra_leading_spaces() {
        let events = parse_sse_events("data:   three spaces\n\n");
        assert_eq!(events[0].data, "  three spaces");
        let no_space = parse_sse_events("data:no-space\n\n");
        assert_eq!(no_space[0].data, "no-space");
    }

    // ---- OpenAI Chat & Responses API SSE usage extraction ----

    #[test]
    fn openai_sse_with_usage_in_final_chunk() {
        let body = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\"usage\":null}\n\n",
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50,\"total_tokens\":150,\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n",
            "data: [DONE]\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_token_usage_from_events(&events).unwrap();
        assert_eq!(usage.provider, Provider::OpenAI);
        assert_eq!(usage.model, "gpt-4o");
        assert_eq!(usage.input_tokens, 100);
        assert_eq!(usage.output_tokens, 50);
        assert_eq!(usage.cache_read_tokens, 40);
    }

    #[test]
    fn openai_responses_api_sse_usage_extracted() {
        let body = concat!(
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.4\",\"usage\":{\"input_tokens\":500,\"output_tokens\":200,\"input_tokens_details\":{\"cached_tokens\":100},\"output_tokens_details\":{\"reasoning_tokens\":75}}}}\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_token_usage_from_events(&events).unwrap();
        assert_eq!(usage.provider, Provider::OpenAI);
        assert_eq!(usage.model, "gpt-5.4");
        assert_eq!(usage.input_tokens, 500);
        assert_eq!(usage.output_tokens, 200);
        assert_eq!(usage.cache_read_tokens, 100);
        assert_eq!(usage.thinking_tokens, 75);
    }

    #[test]
    fn openai_sse_without_usage_returns_none() {
        let body = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\"usage\":null}\n\n",
            "data: [DONE]\n\n"
        );
        let events = parse_sse_events(body);
        assert!(extract_usage_from_events(&events).is_none());
    }

    #[test]
    fn openai_malformed_json_after_usage_still_extracts() {
        let body = concat!(
            "data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":17,\"total_tokens\":59}}\n\n",
            "data: {truncated response\n\n",
            "data: [DONE]\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_usage_from_events(&events).unwrap();
        assert_eq!(usage.input_tokens, 42);
        assert_eq!(usage.output_tokens, 17);
    }

    // ---- Anthropic SSE usage extraction ----

    #[test]
    fn anthropic_sse_extracts_split_usage_and_cache_tokens() {
        let body = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6-20260320\",\"usage\":{\"input_tokens\":200,\"output_tokens\":0,\"cache_creation_input_tokens\":1500,\"cache_read_input_tokens\":3000}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":100}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_token_usage_from_events(&events).unwrap();
        assert_eq!(usage.provider, Provider::Anthropic);
        assert_eq!(usage.model, "claude-sonnet-4-6-20260320");
        assert_eq!(usage.input_tokens, 200);
        assert_eq!(usage.output_tokens, 100);
        assert_eq!(usage.cache_creation_tokens, 1500);
        assert_eq!(usage.cache_read_tokens, 3000);
    }

    #[test]
    fn anthropic_sse_truncated_stream_preserves_input_tokens() {
        // Stream cut off after message_start (no message_delta) MUST still account for input tokens!
        let body = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6-20260320\",\"usage\":{\"input_tokens\":50000,\"output_tokens\":1}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_token_usage_from_events(&events).unwrap();
        assert_eq!(usage.provider, Provider::Anthropic);
        assert_eq!(usage.input_tokens, 50_000);
        assert_eq!(usage.output_tokens, 1);
    }

    // ---- Google Gemini SSE usage extraction ----

    #[test]
    fn google_sse_extracts_thoughts_and_cache_tokens() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi\"}]}}],\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":300,\"candidatesTokenCount\":50}}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\" there\"}]}}],\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":300,\"candidatesTokenCount\":150,\"thoughtsTokenCount\":400,\"cachedContentTokenCount\":120}}\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_token_usage_from_events(&events).unwrap();
        assert_eq!(usage.provider, Provider::Google);
        assert_eq!(usage.model, "gemini-2.5-pro");
        assert_eq!(usage.input_tokens, 300);
        assert_eq!(usage.output_tokens, 150);
        assert_eq!(usage.thinking_tokens, 400);
        assert_eq!(usage.cache_read_tokens, 120);
    }

    #[test]
    fn google_malformed_json_after_usage_still_extracts() {
        let body = concat!(
            "data: {\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{\"promptTokenCount\":100,\"candidatesTokenCount\":50}}\n\n",
            "data: {truncated\n\n"
        );
        let events = parse_sse_events(body);
        let usage = extract_usage_from_events(&events).unwrap();
        assert_eq!(usage.input_tokens, 100);
        assert_eq!(usage.output_tokens, 50);
    }

    // ---- Sliding-window / split-chunk SSE redaction tests ----

    #[test]
    fn redact_sse_catches_credential_split_across_openai_chunks() {
        let body = concat!(
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Use key sk-pr\"}}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"oj-abcdef1234567890\"}}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"abcdef1234567890ab now\"}}]}\n\n",
            "data: [DONE]\n\n"
        );

        let (redacted, count) = redact_sse_stream(body, &mut SseStreamingProcessor::new()).unwrap();
        assert!(count >= 1, "must catch split credential across chunks");
        assert!(
            !redacted.contains("abcdef1234567890"),
            "secret fragment must not survive in redacted SSE stream: {redacted}"
        );
        assert!(
            redacted.contains("[REDACTED:"),
            "redacted SSE stream must include placeholder: {redacted}"
        );
        // Every non-[DONE] event must remain valid JSON!
        let parsed = parse_sse_events(&redacted);
        assert_eq!(parsed.len(), 4);
        for ev in &parsed[..3] {
            let v: serde_json::Value =
                serde_json::from_str(&ev.data).expect("redacted SSE chunk must be valid JSON");
            assert!(v.get("choices").is_some());
        }
        assert_eq!(parsed[3].data, "[DONE]");
    }

    #[test]
    fn redact_sse_catches_credential_split_across_anthropic_chunks() {
        let body = concat!(
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Token: ghp_1234567890\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"abcdefghij1234567890abcdef done\"}}\n\n"
        );

        let (redacted, count) = redact_sse_stream(body, &mut SseStreamingProcessor::new()).unwrap();
        assert!(
            count >= 1,
            "must catch split GitHub token across Anthropic chunks"
        );
        assert!(!redacted.contains("ghp_1234567890"));
        assert!(!redacted.contains("abcdefghij1234567890"));
        assert!(redacted.contains("[REDACTED:"));
        assert!(redacted.contains("done"));
    }

    #[test]
    fn redact_sse_leaves_clean_stream_unchanged() {
        let body = concat!(
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"world!\"}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let (redacted, count) = redact_sse_stream(body, &mut SseStreamingProcessor::new()).unwrap();
        assert_eq!(count, 0);
        assert_eq!(redacted, body);
    }

    #[test]
    fn empty_and_non_json_events_return_none() {
        assert!(extract_usage_from_events(&[]).is_none());
        let events = vec![SseEvent {
            event_type: None,
            data: "not json at all".to_string(),
        }];
        assert!(extract_usage_from_events(&events).is_none());
    }

    #[test]
    fn streaming_processor_flushes_safe_tokens_immediately_and_redacts_split_secrets() {
        let mut proc = SseStreamingProcessor::new();

        // Chunk 1 ends on whitespace -> flushed immediately (near-zero TTFT!)
        let c1 = b"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n";
        let out1 = proc.push_bytes(c1).unwrap();
        assert!(
            String::from_utf8_lossy(&out1).contains("Hello "),
            "safe token ending in whitespace must flush immediately"
        );

        // Chunk 2 starts a secret without a terminating delimiter -> HELD (zero bytes leaked!)
        let c2 =
            b"data: {\"id\":\"2\",\"choices\":[{\"delta\":{\"content\":\"sk-proj-123456\"}}]}\n\n";
        let out2 = proc.push_bytes(c2).unwrap();
        assert!(
            out2.is_empty(),
            "mid-token secret prefix must be held until delimiter arrives"
        );

        // Chunk 3 completes the secret and ends on space -> redacted & flushed immediately!
        let c3 = b"data: {\"id\":\"3\",\"choices\":[{\"delta\":{\"content\":\"7890abcdefghij1234567890 \"}}]}\n\n";
        let out3 = proc.push_bytes(c3).unwrap();
        let out3_str = String::from_utf8_lossy(&out3);
        assert!(
            out3_str.contains("[REDACTED:"),
            "split secret must be redacted: {out3_str}"
        );
        assert!(!out3_str.contains("sk-proj-123456"));
        assert!(proc.total_redactions() >= 1);

        // Chunk 4 delivers usage + [DONE]
        let c4 = b"data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":25}}\n\ndata: [DONE]\n\n";
        let out4 = proc.push_bytes(c4).unwrap();
        assert!(String::from_utf8_lossy(&out4).contains("[DONE]"));

        let _tail = proc.finish().unwrap();
        let report = proc.usage_report(None, false).unwrap();
        assert!(report.final_output);
        assert_eq!(report.usage.input_tokens, 100);
        assert_eq!(report.usage.output_tokens, 25);
    }

    fn choice(index: u64, text: &str) -> String {
        format!(
            "data: {}\n\n",
            serde_json::json!({"choices":[{"index":index,"delta":{"content":text}}]})
        )
    }

    #[test]
    fn leading_space_word_tokens_flush_the_preceding_word() {
        let mut stream = SseStreamingProcessor::new();
        assert!(stream
            .push_bytes(choice(0, "Hello").as_bytes())
            .unwrap()
            .is_empty());
        let output = stream.push_bytes(choice(0, " world").as_bytes()).unwrap();
        assert!(String::from_utf8(output).unwrap().contains("Hello"));
    }

    #[test]
    fn parallel_choices_keep_independent_redaction_and_ordered_metadata() {
        let mut stream = SseStreamingProcessor::new();
        for frame in [
            choice(1, "Bearer "),
            choice(0, "hello "),
            "id: 7\r\nretry: 500\r\n: ping\r\n\r\n".to_owned(),
            choice(1, "exampleexample"),
        ] {
            assert!(stream.push_bytes(frame.as_bytes()).unwrap().is_empty());
        }
        let bytes = stream
            .push_bytes(choice(1, "exampleexample ").as_bytes())
            .unwrap();
        let output = String::from_utf8(bytes).unwrap();
        assert!(output.contains("[REDACTED:Bearer Token:"));
        assert!(!output.contains("exampleexample"));
        assert!(output.find("hello ").unwrap() < output.find("id: 7\nretry: 500\n: ping").unwrap());
    }

    #[test]
    fn pem_redaction_covers_contents_through_complete_footer_and_keeps_following_text() {
        let mut stream = SseStreamingProcessor::new();
        for segment in [
            "-----BEGIN ",
            "PRIVATE KEY-----\n",
            "example key body\n",
            "-----END ",
        ] {
            assert!(stream
                .push_bytes(choice(0, segment).as_bytes())
                .unwrap()
                .is_empty());
        }
        let bytes = stream
            .push_bytes(choice(0, "PRIVATE KEY----- safe ").as_bytes())
            .unwrap();
        let output = String::from_utf8(bytes).unwrap();
        assert!(output.contains("[REDACTED:Private Key:"));
        assert!(!output.contains("example key body"));
        assert!(!output.contains("PRIVATE KEY-----"));
        assert!(output.contains(" safe "));
    }

    #[test]
    fn split_tool_arguments_and_secondary_gemini_parts_are_scanned() {
        let mut stream = SseStreamingProcessor::new();
        let mut output = Vec::new();
        for (part, arguments) in [
            ("sk-proj-abcdefghij", r#"{"key":"sk-proj-abcdefghij"#),
            ("0123456789abcdef ", r#"0123456789abcdef"}"#),
        ] {
            let json = serde_json::json!({
                "choices":[{"index":1,"delta":{"tool_calls":[{"index":2,"function":{"arguments":arguments}}]}}],
                "candidates":[{"index":1,"content":{"parts":[{"text":"safe "},{"text":part}]}}]
            });
            output.extend(
                stream
                    .push_bytes(format!("data: {json}\r\r").as_bytes())
                    .unwrap(),
            );
        }
        output.extend(stream.finish().unwrap());
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("[REDACTED:OpenAI API Key:").count(), 2);
        assert!(!output.contains("abcdefghij"));
        for event in parse_sse_events(&output) {
            serde_json::from_str::<Value>(&event.data).unwrap();
        }
    }

    #[test]
    fn interleaved_tool_arguments_remain_valid_after_redacting_decoded_values() {
        let mut stream = SseStreamingProcessor::new();
        let mut output = Vec::new();
        let clean = [r#"  { "tag": "#, r#""case \"B\"" }  "#];
        let protected = [
            r#"{"headers":{"Authorization":"B\u0065a"#,
            r#"rer exampleexampleexampleexample"},"enabled":true,"AWS_SECRET_ACCESS_KEY":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        ];
        for fragments in [
            [(0, protected[0]), (1, clean[0])],
            [(1, clean[1]), (0, protected[1])],
        ] {
            let calls: Vec<_> = fragments.iter().map(|(index, arguments)| serde_json::json!({"index":index, "function":{"arguments":arguments}})).collect();
            let event = serde_json::json!({"choices":[{"index":0, "delta":{"tool_calls":calls}}]});
            assert!(stream
                .push_bytes(format!("data: {event}\n\n").as_bytes())
                .unwrap()
                .is_empty());
        }
        output.extend(stream.push_bytes(b"data: [DONE]\n\n").unwrap());
        let events = parse_sse_events(std::str::from_utf8(&output).unwrap());
        let mut args = [String::new(), String::new()];
        let mut clean_fragments = Vec::new();
        for event in &events[..2] {
            let json: Value = serde_json::from_str(&event.data).unwrap();
            for call in json["choices"][0]["delta"]["tool_calls"]
                .as_array()
                .unwrap()
            {
                let i = usize::try_from(call["index"].as_u64().unwrap()).unwrap();
                let part = call["function"]["arguments"].as_str().unwrap();
                args[i].push_str(part);
                if i == 1 {
                    clean_fragments.push(part.to_owned());
                }
            }
        }
        let decoded: Value = serde_json::from_str(&args[0]).unwrap();
        assert!(decoded["headers"]["Authorization"]
            .as_str()
            .unwrap()
            .starts_with("[REDACTED:Bearer Token:"));
        assert_eq!(decoded["enabled"], true);
        assert!(decoded["AWS_SECRET_ACCESS_KEY"]
            .as_str()
            .unwrap()
            .starts_with("[REDACTED:AWS Secret Access Key:"));
        assert!(!args[0].contains("exampleexample"));
        assert_eq!(clean_fragments, clean);
    }

    #[test]
    fn anthropic_and_responses_tool_arguments_are_decoded_before_redaction() {
        let args = format!(
            r#"{{"token":"sk\u002d{}","notes":["café"]}}"#,
            "abc123".repeat(6)
        );
        let cases = [
            (
                serde_json::json!({"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":args}}),
                serde_json::json!({"type":"content_block_stop","index":3}),
                "/delta/partial_json",
            ),
            (
                serde_json::json!({"type":"response.function_call_arguments.delta","output_index":2,"delta":args}),
                serde_json::json!({"type":"response.function_call_arguments.done","output_index":2,"arguments":args}),
                "/delta",
            ),
        ];
        for (delta, done, path) in cases {
            let mut stream = SseStreamingProcessor::new();
            assert!(stream
                .push_bytes(format!("data: {delta}\n\n").as_bytes())
                .unwrap()
                .is_empty());
            let output = stream
                .push_bytes(format!("data: {done}\n\n").as_bytes())
                .unwrap();
            let frames = parse_sse_events(std::str::from_utf8(&output).unwrap());
            for (i, frame) in frames.iter().enumerate() {
                let json: Value = serde_json::from_str(&frame.data).unwrap();
                if let Some(text) = json
                    .pointer(if i == 0 { path } else { "/arguments" })
                    .and_then(Value::as_str)
                {
                    let doc: Value = serde_json::from_str(text).unwrap();
                    assert!(doc["token"]
                        .as_str()
                        .unwrap()
                        .starts_with("[REDACTED:OpenAI API Key:"));
                    assert_eq!(doc["notes"][0], "café");
                }
            }
        }
    }

    #[test]
    fn unfinished_tool_arguments_obey_the_queue_limits_and_fail_closed_on_eof() {
        let mut stream = SseStreamingProcessor::new();
        let fragment =
            b"data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{ \"}\n\n";
        assert!(stream.push_bytes(fragment).unwrap().is_empty());
        assert!(stream.finish().is_err());
        let mut stream = SseStreamingProcessor::new();
        for _ in 0..MAX_PENDING_FRAMES {
            assert!(stream.push_bytes(fragment).unwrap().is_empty());
        }
        assert!(stream.push_bytes(fragment).is_err());
    }

    #[test]
    fn undecodable_oversized_and_unfinished_frames_are_never_forwarded() {
        let mut stream = SseStreamingProcessor::new();
        assert!(stream.push_bytes(b"data: \xff\n\n").is_err());
        assert!(SseStreamingProcessor::new()
            .push_bytes(&vec![b'x'; MAX_PENDING_BYTES + 1])
            .is_err());
        let mut partial = SseStreamingProcessor::new();
        assert!(partial.push_bytes(b"data: unfinished").unwrap().is_empty());
        assert!(partial.finish().unwrap().is_empty());
        let mut stream = SseStreamingProcessor::new();
        assert!(stream
            .push_bytes(choice(0, "unfinished").as_bytes())
            .unwrap()
            .is_empty());
        for _ in 1..MAX_PENDING_FRAMES {
            assert!(stream.push_bytes(b": heartbeat\n\n").unwrap().is_empty());
        }
        assert!(stream.push_bytes(b": heartbeat\n\n").is_err());
    }

    #[test]
    fn interim_usage_becomes_final_only_on_provider_completion() {
        let cases = [
            (
                "google",
                serde_json::json!({"candidates":[{"content":{"parts":[{"text":"working "}]}}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":1}}),
                serde_json::json!({"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":0}}),
            ),
            (
                "openai_responses",
                serde_json::json!({"type":"response.in_progress","response":{"usage":{"input_tokens":12,"output_tokens":1}}}),
                serde_json::json!({"type":"response.completed","response":{"usage":{"input_tokens":12,"output_tokens":0}}}),
            ),
            (
                "openai",
                serde_json::json!({"choices":[{"delta":{"content":"working "},"finish_reason":null}],"usage":{"prompt_tokens":12,"completion_tokens":1}}),
                serde_json::json!({"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":0}}),
            ),
        ];
        for (dialect, interim, terminal) in cases {
            let mut proc = SseStreamingProcessor::new();
            proc.push_bytes(format!("data: {interim}\n\n").as_bytes())
                .unwrap();
            assert!(
                !proc.usage_report(Some(dialect), true).unwrap().final_output,
                "{dialect} interim count"
            );
            proc.push_bytes(format!("data: {terminal}\n\n").as_bytes())
                .unwrap();
            let report = proc.usage_report(Some(dialect), true).unwrap();
            assert!(report.final_output, "{dialect} terminal count");
            assert_eq!(report.usage.output_tokens, 0);
        }
    }

    #[test]
    fn streaming_processor_tracks_anthropic_1h_cache_and_partial_stream_usage() {
        let mut proc = SseStreamingProcessor::new();
        let start_chunk = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":500,\"cache_creation_input_tokens\":3000,\"cache_creation\":{\"ephemeral_5m_input_tokens\":1000,\"ephemeral_1h_input_tokens\":2000},\"cache_read_input_tokens\":400}}}\n\n"
        );
        let _ = proc.push_bytes(start_chunk.as_bytes()).unwrap();

        // Even if the client cancels before `message_delta` arrives, usage is already captured!
        let report = proc
            .usage_report(None, false)
            .expect("partial stream usage must be available immediately after message_start");
        assert!(!report.final_output);
        let partial = report.usage;
        assert_eq!(partial.input_tokens, 500);
        assert_eq!(partial.cache_creation_tokens, 1000);
        assert_eq!(partial.cache_creation_1h_tokens, 2000);
        assert_eq!(partial.cache_read_tokens, 400);
    }
}

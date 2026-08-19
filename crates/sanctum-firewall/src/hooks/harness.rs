//! Agent-harness detection, payload normalisation, and decision encoding.
//!
//! Three harnesses run the same Sanctum hook binary, and each one speaks a
//! slightly different dialect of the same conversation:
//!
//! | Harness | Payload keys | Block channel |
//! |---------|--------------|---------------|
//! | Claude Code | `snake_case` (`tool_name`, `tool_input`, `tool_response`) | exit code 2 + stderr |
//! | Grok CLI | camelCase (`toolName`, `toolInput`, `toolResult`) | exit code 2, or `{"decision":"deny"}` on stdout |
//! | Cursor | per-event `snake_case` shapes (`command`, `file_path`, …) | `{"permission":"deny"}` on stdout, exit code 2 |
//!
//! A dialect Sanctum does not understand is a dialect it cannot police: an
//! unparsed payload means the file path or command never reaches a check, so
//! every harness is normalised into the canonical Claude Code shape before any
//! handler runs.

use serde_json::{json, Value};

use super::protocol::HookDecision;

/// The agent harness that invoked this hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    /// Claude Code — `snake_case` payload; exit code and stderr carry the decision.
    ClaudeCode,
    /// Grok CLI — camelCase payload; also honours a JSON decision on stdout.
    Grok,
    /// Cursor — per-event payload shapes; honours a `permission` object on stdout.
    Cursor,
}

/// Cursor hook events that carry a shell command rather than a tool call.
const CURSOR_SHELL_EVENTS: &[&str] = &["beforeShellExecution", "afterShellExecution"];

/// Cursor hook events that carry a file read.
const CURSOR_READ_EVENTS: &[&str] = &["beforeReadFile", "beforeTabFileRead"];

/// Cursor hook events that carry a file edit.
const CURSOR_EDIT_EVENTS: &[&str] = &["afterFileEdit", "afterTabFileEdit"];

/// Cursor hook events that carry an MCP tool call.
const CURSOR_MCP_EVENTS: &[&str] = &["beforeMCPExecution", "afterMCPExecution"];

/// Cursor hook events that already carry a generic tool call.
const CURSOR_TOOL_EVENTS: &[&str] = &["preToolUse", "postToolUse", "postToolUseFailure"];

/// Every Cursor event name Sanctum recognises, including the ones it does not
/// normalise (lifecycle events), because recognising the name is what tells
/// [`Harness::detect`] which dialect it is reading.
const CURSOR_OTHER_EVENTS: &[&str] = &[
    "sessionStart",
    "sessionEnd",
    "beforeSubmitPrompt",
    "afterAgentResponse",
    "afterAgentThought",
    "subagentStart",
    "subagentStop",
    "preCompact",
    "stop",
    "workspaceOpen",
];

/// Keys that only Cursor puts at the top level of a hook payload.
const CURSOR_MARKER_KEYS: &[&str] = &["conversation_id", "generation_id", "workspace_roots"];

/// Keys that only Grok puts at the top level of a hook payload.
const GROK_MARKER_KEYS: &[&str] = &[
    "toolName",
    "toolInput",
    "hookEventName",
    "workspaceRoot",
    "toolUseId",
];

impl Harness {
    /// Identify the harness from the shape of the raw hook payload.
    ///
    /// Cursor is checked first because its `preToolUse` payload uses the same
    /// `tool_name`/`tool_input` spelling as Claude Code and is distinguishable
    /// only by its event name or envelope keys. Anything unrecognised is
    /// treated as Claude Code, the conservative choice: exit code 2 blocks in
    /// every harness, so an unknown dialect still fails closed.
    #[must_use]
    pub fn detect(raw: &Value) -> Self {
        let has = |key: &str| raw.get(key).is_some();
        let event = raw
            .get("hook_event_name")
            .or_else(|| raw.get("hookEventName"))
            .and_then(Value::as_str)
            .unwrap_or("");

        if CURSOR_MARKER_KEYS.iter().any(|k| has(k)) || is_cursor_event(event) {
            return Self::Cursor;
        }
        if GROK_MARKER_KEYS.iter().any(|k| has(k)) {
            return Self::Grok;
        }
        Self::ClaudeCode
    }

    /// The JSON decision object this harness reads from stdout, if any.
    ///
    /// Claude Code reads the exit code and stderr, so it gets `None`. Grok
    /// reads `{"decision": …}`, Cursor reads `{"permission": …}`; both are
    /// written in addition to the exit code, never instead of it.
    #[must_use]
    pub fn decision_json(self, decision: HookDecision, message: Option<&str>) -> Option<String> {
        let reason = message.unwrap_or("blocked by policy");
        match self {
            Self::ClaudeCode => None,
            Self::Grok => match decision {
                HookDecision::Block => Some(json!({"decision": "deny", "reason": reason}).to_string()),
                // Grok treats exit 0 as allow; an explicit object documents it.
                HookDecision::Allow | HookDecision::Warn => {
                    Some(json!({"decision": "allow"}).to_string())
                }
            },
            Self::Cursor => match decision {
                HookDecision::Block => Some(
                    // Both spellings are emitted: Cursor's schema has used
                    // camelCase and snake_case across releases, and an ignored
                    // extra key is free while a missed one loses the reason.
                    json!({
                        "permission": "deny",
                        "userMessage": reason,
                        "agentMessage": reason,
                        "user_message": reason,
                        "agent_message": reason,
                    })
                    .to_string(),
                ),
                HookDecision::Warn => Some(
                    json!({
                        "permission": "allow",
                        "userMessage": reason,
                        "user_message": reason,
                    })
                    .to_string(),
                ),
                HookDecision::Allow => Some(json!({"permission": "allow"}).to_string()),
            },
        }
    }
}

/// Returns true when `event` is a Cursor hook event name.
fn is_cursor_event(event: &str) -> bool {
    CURSOR_SHELL_EVENTS
        .iter()
        .chain(CURSOR_READ_EVENTS)
        .chain(CURSOR_EDIT_EVENTS)
        .chain(CURSOR_MCP_EVENTS)
        .chain(CURSOR_TOOL_EVENTS)
        .chain(CURSOR_OTHER_EVENTS)
        .any(|known| *known == event)
}

/// Rewrite a raw hook payload into the canonical Claude Code shape.
///
/// The canonical shape is `{"tool_name": …, "tool_input": …, "tool_response": …}`,
/// which is what [`super::protocol::HookInput`] deserialises. Claude Code and
/// Grok payloads already carry those keys (Grok via serde aliases), so they are
/// returned unchanged apart from a defaulted `tool_name`. Cursor spreads the
/// same information across per-event top-level fields and is rebuilt here.
#[must_use]
pub fn normalise_payload(harness: Harness, raw: Value) -> Value {
    match harness {
        Harness::ClaudeCode | Harness::Grok => raw,
        Harness::Cursor => normalise_cursor_payload(&raw),
    }
}

/// Rebuild a Cursor payload into the canonical shape.
fn normalise_cursor_payload(raw: &Value) -> Value {
    let event = raw
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let get_str = |key: &str| {
        raw.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };

    if CURSOR_SHELL_EVENTS.contains(&event.as_str()) {
        return json!({
            "hook_event_name": event,
            "tool_name": "Bash",
            "tool_input": { "command": get_str("command"), "cwd": get_str("cwd") },
            "tool_response": { "stdout": get_str("output"), "stderr": "" },
        });
    }

    if CURSOR_READ_EVENTS.contains(&event.as_str()) {
        return json!({
            "hook_event_name": event,
            "tool_name": "Read",
            "tool_input": { "file_path": get_str("file_path") },
            "tool_response": {},
        });
    }

    if CURSOR_EDIT_EVENTS.contains(&event.as_str()) {
        return json!({
            "hook_event_name": event,
            "tool_name": "Edit",
            "tool_input": {
                "file_path": get_str("file_path"),
                "edits": raw.get("edits").cloned().unwrap_or(Value::Null),
            },
            "tool_response": {},
        });
    }

    if CURSOR_MCP_EVENTS.contains(&event.as_str()) {
        return json!({
            "hook_event_name": event,
            "tool_name": get_str("tool_name"),
            "tool_input": embedded_json(raw.get("tool_input")),
            "tool_response": embedded_json(raw.get("result_json")),
        });
    }

    // preToolUse / postToolUse already carry tool_name and tool_input; only the
    // tool output needs lifting out of its JSON string.
    let mut normalised = raw.clone();
    if let Some(obj) = normalised.as_object_mut() {
        obj.entry("tool_name")
            .or_insert_with(|| Value::String(event.clone()));
        obj.entry("tool_input").or_insert_with(|| json!({}));
        let response = embedded_json(raw.get("tool_output"));
        obj.insert("tool_response".to_owned(), response);
    }
    normalised
}

/// Interpret a field that may hold either a JSON value or a JSON-encoded string.
///
/// Cursor passes `tool_input` to `beforeMCPExecution` and `tool_output` to
/// `postToolUse` as strings containing JSON. A string that does not parse is
/// kept verbatim under `stdout`, so a plain-text tool output is still scanned
/// for credentials rather than dropped.
fn embedded_json(value: Option<&Value>) -> Value {
    match value {
        None | Some(Value::Null) => json!({}),
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .unwrap_or_else(|_| json!({ "stdout": s.clone(), "stderr": "" })),
        Some(other) => other.clone(),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{normalise_payload, Harness};
    use crate::hooks::protocol::{HookDecision, HookInput};
    use serde_json::json;

    #[test]
    fn detects_claude_code_payload() {
        let raw = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" }
        });
        assert_eq!(Harness::detect(&raw), Harness::ClaudeCode);
    }

    #[test]
    fn detects_grok_payload() {
        let raw = json!({
            "hookEventName": "pre_tool_use",
            "toolName": "run_terminal_command",
            "toolInput": { "command": "ls" }
        });
        assert_eq!(Harness::detect(&raw), Harness::Grok);
    }

    #[test]
    fn detects_cursor_shell_payload() {
        let raw = json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "c1",
            "command": "ls",
            "cwd": "/tmp"
        });
        assert_eq!(Harness::detect(&raw), Harness::Cursor);
    }

    #[test]
    fn detects_cursor_pre_tool_use_by_event_name() {
        // Cursor's preToolUse uses the same key spelling as Claude Code; only
        // the event name separates them.
        let raw = json!({
            "hook_event_name": "preToolUse",
            "tool_name": "Shell",
            "tool_input": { "command": "ls" }
        });
        assert_eq!(Harness::detect(&raw), Harness::Cursor);
    }

    #[test]
    fn unrecognised_payload_defaults_to_claude_code() {
        let raw = json!({ "something": "else" });
        assert_eq!(Harness::detect(&raw), Harness::ClaudeCode);
    }

    #[test]
    fn normalises_cursor_shell_event_into_bash_tool_call() {
        let raw = json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "c1",
            "command": "cat /etc/passwd",
            "cwd": "/tmp",
            "sandbox": false
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor shell payload should deserialise");
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.tool_input["command"], "cat /etc/passwd");
    }

    #[test]
    fn normalises_cursor_after_shell_output_into_tool_response() {
        let raw = json!({
            "hook_event_name": "afterShellExecution",
            "conversation_id": "c1",
            "command": "printenv",
            "output": "AWS_SECRET_ACCESS_KEY=abc",
            "duration": 12
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor shell payload should deserialise");
        assert_eq!(input.tool_response["stdout"], "AWS_SECRET_ACCESS_KEY=abc");
    }

    #[test]
    fn normalises_cursor_read_event_into_read_tool_call() {
        let raw = json!({
            "hook_event_name": "beforeReadFile",
            "conversation_id": "c1",
            "file_path": "/home/u/.ssh/id_rsa",
            "content": ""
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor read payload should deserialise");
        assert_eq!(input.tool_name, "Read");
        assert_eq!(input.tool_input["file_path"], "/home/u/.ssh/id_rsa");
    }

    #[test]
    fn normalises_cursor_file_edit_event() {
        let raw = json!({
            "hook_event_name": "afterFileEdit",
            "conversation_id": "c1",
            "file_path": "/repo/src/main.rs",
            "edits": [{ "old_string": "a", "new_string": "b" }]
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor edit payload should deserialise");
        assert_eq!(input.tool_name, "Edit");
        assert_eq!(input.tool_input["file_path"], "/repo/src/main.rs");
    }

    #[test]
    fn normalises_cursor_mcp_event_with_stringified_input() {
        let raw = json!({
            "hook_event_name": "beforeMCPExecution",
            "conversation_id": "c1",
            "tool_name": "narsil__find_symbols",
            "tool_input": "{\"path\":\"/repo\"}",
            "command": "narsil-mcp"
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor MCP payload should deserialise");
        assert_eq!(input.tool_name, "narsil__find_symbols");
        assert_eq!(input.tool_input["path"], "/repo");
    }

    #[test]
    fn normalises_cursor_pre_tool_use_passthrough() {
        let raw = json!({
            "hook_event_name": "preToolUse",
            "conversation_id": "c1",
            "tool_name": "Shell",
            "tool_input": { "command": "ls" },
            "tool_use_id": "t1"
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor tool payload should deserialise");
        assert_eq!(input.tool_name, "Shell");
        assert_eq!(input.tool_input["command"], "ls");
    }

    #[test]
    fn cursor_post_tool_use_lifts_plain_text_output() {
        let raw = json!({
            "hook_event_name": "postToolUse",
            "conversation_id": "c1",
            "tool_name": "Shell",
            "tool_input": { "command": "cat key" },
            "tool_output": "not json at all"
        });
        let input: HookInput = serde_json::from_value(normalise_payload(Harness::Cursor, raw))
            .expect("normalised Cursor tool payload should deserialise");
        assert_eq!(input.tool_response["stdout"], "not json at all");
    }

    #[test]
    fn claude_code_payload_is_left_untouched() {
        let raw = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" }
        });
        assert_eq!(
            normalise_payload(Harness::ClaudeCode, raw.clone()),
            raw,
            "Claude Code payloads must pass through unchanged"
        );
    }

    #[test]
    fn claude_code_gets_no_stdout_decision() {
        assert!(Harness::ClaudeCode
            .decision_json(HookDecision::Block, Some("nope"))
            .is_none());
    }

    #[test]
    fn grok_block_emits_deny_decision() {
        let out = Harness::Grok
            .decision_json(HookDecision::Block, Some("credential read"))
            .expect("Grok blocks carry a stdout decision");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("decision should be valid JSON");
        assert_eq!(parsed["decision"], "deny");
        assert_eq!(parsed["reason"], "credential read");
    }

    #[test]
    fn cursor_block_emits_deny_permission_in_both_spellings() {
        let out = Harness::Cursor
            .decision_json(HookDecision::Block, Some("credential read"))
            .expect("Cursor blocks carry a stdout decision");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("decision should be valid JSON");
        assert_eq!(parsed["permission"], "deny");
        assert_eq!(parsed["userMessage"], "credential read");
        assert_eq!(parsed["user_message"], "credential read");
    }

    #[test]
    fn cursor_allow_emits_allow_permission() {
        let out = Harness::Cursor
            .decision_json(HookDecision::Allow, None)
            .expect("Cursor allows carry a stdout decision");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("decision should be valid JSON");
        assert_eq!(parsed["permission"], "allow");
    }
}

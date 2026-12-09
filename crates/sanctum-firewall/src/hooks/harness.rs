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
    /// Claude Code — `snake_case` payload; exit code 2 / stderr for block, JSON `permissionDecision: "ask"` for ask.
    ClaudeCode,
    /// Grok CLI — camelCase payload; honours a JSON decision on stdout.
    Grok,
    /// Cursor — per-event payload shapes; honours a `permission` object on stdout (`allow` | `ask` | `deny`).
    Cursor,
    /// `OpenAI` Codex CLI — `snake_case` / `tool_name` payload with JSON decision support.
    Codex,
    /// Google Gemini CLI — `PreToolUse` / `BeforeTool` JSON hook dialect.
    Gemini,
    /// Windsurf / Cascade — hook dialect (`agent_action_name` / `tool_info`).
    Windsurf,
    /// `OpenCode` / Cline / generic JSON hook harness.
    OpenCode,
    /// Cline executable hook adapter.
    Cline,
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
    /// Parse a client selected by a registered hook command.
    #[must_use]
    pub fn from_name(value: &str) -> Option<Self> {
        [
            Self::ClaudeCode,
            Self::Grok,
            Self::Cursor,
            Self::Codex,
            Self::Gemini,
            Self::Windsurf,
            Self::OpenCode,
            Self::Cline,
        ]
        .into_iter()
        .find(|client| client.as_str() == value)
    }

    /// Canonical lowercase identifier for this harness (exposed to CEL rules & telemetry).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude",
            Self::Grok => "grok",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::Windsurf => "windsurf",
            Self::OpenCode => "opencode",
            Self::Cline => "cline",
        }
    }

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
        if has("agent_action_name") && has("tool_info") {
            return Self::Windsurf;
        }
        if matches!(
            event,
            "BeforeTool" | "AfterTool" | "BeforeToolUse" | "AfterToolUse"
        ) || raw.get("harness").and_then(Value::as_str) == Some("gemini")
        {
            return Self::Gemini;
        }
        if raw.get("harness").and_then(Value::as_str) == Some("codex")
            || has("codex_session_id")
            || has("turn_id")
            || matches!(event, "PreCommand" | "PostCommand")
        {
            return Self::Codex;
        }
        if raw.get("harness").and_then(Value::as_str) == Some("opencode")
            || has("opencode_session_id")
        {
            return Self::OpenCode;
        }
        if GROK_MARKER_KEYS.iter().any(|k| has(k)) {
            return Self::Grok;
        }
        Self::ClaudeCode
    }

    /// The JSON decision object this harness reads from stdout, if any.
    ///
    /// Claude Code reads exit code 2 + stderr for blocks, and structured
    /// `hookSpecificOutput.permissionDecision: "ask"` on stdout for interactive
    /// confirmation prompts. Grok reads `{"decision": …}`, Cursor reads
    /// `{"permission": …}`, and Codex/Gemini/Windsurf/OpenCode accept standard
    /// decision JSON alongside exit codes.
    #[must_use]
    pub fn decision_json(self, decision: HookDecision, message: Option<&str>) -> Option<String> {
        let reason = message.unwrap_or("blocked by policy");
        match self {
            Self::ClaudeCode => match decision {
                HookDecision::Ask => Some(
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "ask",
                            "permissionDecisionReason": reason,
                        }
                    })
                    .to_string(),
                ),
                HookDecision::Allow | HookDecision::Warn | HookDecision::Block => None,
            },
            Self::Codex | Self::Windsurf => None, // Exit code 2 carries a denial.
            Self::Grok | Self::Gemini | Self::OpenCode | Self::Cline => match decision {
                HookDecision::Block => {
                    Some(json!({"decision": "deny", "reason": reason}).to_string())
                }
                HookDecision::Ask => Some(json!({"decision": "ask", "reason": reason}).to_string()),
                HookDecision::Warn => {
                    Some(json!({"decision": "allow", "reason": reason}).to_string())
                }
                HookDecision::Allow => Some(json!({"decision": "allow"}).to_string()),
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
                HookDecision::Ask => Some(
                    json!({
                        "permission": "ask",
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
        Harness::Grok => normalise_generic_tool_payload(normalise_grok_aliases(raw)),
        Harness::ClaudeCode | Harness::Codex | Harness::Cline | Harness::OpenCode => {
            normalise_generic_tool_payload(raw)
        }
        Harness::Gemini => {
            let mut input = normalise_generic_tool_payload(raw);
            if let Some(context) = input.get("mcp_context") {
                if let (Some(server), Some(tool)) = (
                    context.get("server_name").and_then(Value::as_str),
                    context.get("tool_name").and_then(Value::as_str),
                ) {
                    input["tool_name"] = Value::String(format!("mcp__{server}__{tool}"));
                }
            }
            if let Some(output) = input.pointer("/tool_response/llmContent") {
                input["tool_response"] = json!({"stdout": output.as_str().map_or_else(|| output.to_string(), str::to_owned)});
            }
            input
        }
        Harness::Cursor => normalise_cursor_payload(&raw),
        Harness::Windsurf => normalise_windsurf_payload(&raw),
    }
}

/// Grok emits both its camelCase fields and Claude-compatible aliases in the same
/// event. Collapse identical values. Keep conflicting fields for `HookInput`'s
/// duplicate-field check, which rejects them before policy evaluation.
fn normalise_grok_aliases(mut raw: Value) -> Value {
    if let Some(obj) = raw.as_object_mut() {
        for (canonical, aliases) in [
            ("tool_name", &["toolName"][..]),
            ("tool_input", &["toolInput"][..]),
            (
                "tool_response",
                &["toolResult", "toolResponse", "tool_result"][..],
            ),
        ] {
            for &alias in aliases {
                if let Some(value) = obj.remove(alias) {
                    match obj.get(canonical) {
                        None => {
                            obj.insert(canonical.to_owned(), value);
                        }
                        Some(existing) if *existing != value => {
                            obj.insert(alias.to_owned(), value);
                            return raw;
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }
    raw
}

/// Normalise minor field aliases across Claude/Grok/Codex/Gemini/OpenCode without
/// fabricating missing required fields (so malformed payloads still fail closed).
fn normalise_generic_tool_payload(mut raw: Value) -> Value {
    if let Some(obj) = raw.as_object_mut() {
        // Grok's `use_tool` wrapper nests the real MCP tool name inside `toolInput.tool_name` / `toolInput.name`.
        let is_use_tool = obj
            .get("tool_name")
            .or_else(|| obj.get("toolName"))
            .and_then(Value::as_str)
            .is_some_and(|n| matches!(n, "use_tool" | "search_tool"));
        if is_use_tool {
            if let Some(inner_name) = obj
                .get("tool_input")
                .or_else(|| obj.get("toolInput"))
                .and_then(|ti| {
                    ti.get("tool_name")
                        .or_else(|| ti.get("name"))
                        .or_else(|| ti.get("tool"))
                })
                .and_then(Value::as_str)
                .map(str::to_owned)
            {
                if obj.contains_key("toolName") {
                    obj.insert("toolName".to_owned(), Value::String(inner_name));
                } else {
                    obj.insert("tool_name".to_owned(), Value::String(inner_name));
                }
            }
        }
    }
    raw
}

/// Bind a native MCP method to the server reported by the client. Older hooks
/// supply only the qualified name. A bare method cannot identify a server.
fn native_mcp_name(server: Option<&Value>, tool: Option<&Value>) -> Option<String> {
    let tool = tool?.as_str()?.trim();
    if tool.is_empty() {
        return None;
    }
    let (prefix, method) = crate::mcp::policy::extract_mcp_server_and_tool(tool);
    if let Some(server) = server {
        let server = server.as_str()?.trim();
        if server.is_empty() || server.contains("__") {
            return None;
        }
        // A name supplied by the tool must never select a different server.
        let method = if prefix.as_deref() == Some(server) {
            &method
        } else {
            tool
        };
        return Some(format!("mcp__{server}__{method}"));
    }
    prefix.map(|_| tool.to_owned())
}

/// Rebuild a Windsurf Cascade hook payload into canonical `HookInput` shape.
fn normalise_windsurf_payload(raw: &Value) -> Value {
    let action = raw
        .get("agent_action_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let info = raw.get("tool_info").cloned().unwrap_or(Value::Null);
    if matches!(action, "pre_mcp_tool_use" | "post_mcp_tool_use") {
        return json!({
            "hook_event_name": action,
            "tool_name": native_mcp_name(info.get("mcp_server_name"), info.get("mcp_tool_name").or_else(|| info.get("tool_name"))),
            "tool_input": info.get("mcp_tool_arguments"),
            "tool_response": info.get("mcp_result").or_else(|| raw.get("tool_output")),
        });
    }
    let tool_name = match action {
        "pre_run_command" | "post_run_command" => "Bash",
        "pre_read_code" | "post_read_code" => "Read",
        "pre_write_code" | "post_write_code" => "Write",
        _ => "",
    };
    if tool_name.is_empty() {
        // Leave missing `tool_name` so `HookInput` deserialisation fails closed.
        return json!({ "tool_input": info });
    }
    let mut normalised_input = info;
    if let Some(map) = normalised_input.as_object_mut() {
        if let Some(cmd) = map.get("command_line").cloned() {
            map.entry("command").or_insert(cmd);
        }
    }
    json!({
        "hook_event_name": action,
        "tool_name": tool_name,
        "tool_input": normalised_input,
        "tool_response": raw.get("tool_output").cloned().unwrap_or(Value::Null),
    })
}

/// Rebuild a Cursor payload into the canonical shape without fabricating
/// missing required fields (so malformed payloads fail closed).
fn normalise_cursor_payload(raw: &Value) -> Value {
    let event = raw
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let get_opt_str = |key: &str| raw.get(key).and_then(Value::as_str).map(str::to_owned);

    if CURSOR_SHELL_EVENTS.contains(&event.as_str()) {
        let mut tool_input = serde_json::Map::new();
        if let Some(cmd) = get_opt_str("command") {
            tool_input.insert("command".to_owned(), Value::String(cmd));
        }
        if let Some(cwd) = get_opt_str("cwd") {
            tool_input.insert("cwd".to_owned(), Value::String(cwd));
        }
        return json!({
            "hook_event_name": event,
            "tool_name": "Bash",
            "tool_input": Value::Object(tool_input),
            "tool_response": { "stdout": get_opt_str("output").unwrap_or_default(), "stderr": "" },
        });
    }

    if CURSOR_READ_EVENTS.contains(&event.as_str()) {
        let mut tool_input = serde_json::Map::new();
        if let Some(fp) = get_opt_str("file_path") {
            tool_input.insert("file_path".to_owned(), Value::String(fp));
        }
        return json!({
            "hook_event_name": event,
            "tool_name": "Read",
            "tool_input": Value::Object(tool_input),
            "tool_response": {},
        });
    }

    if CURSOR_EDIT_EVENTS.contains(&event.as_str()) {
        let mut tool_input = serde_json::Map::new();
        if let Some(fp) = get_opt_str("file_path") {
            tool_input.insert("file_path".to_owned(), Value::String(fp));
        }
        tool_input.insert(
            "edits".to_owned(),
            raw.get("edits").cloned().unwrap_or(Value::Null),
        );
        return json!({
            "hook_event_name": event,
            "tool_name": "Edit",
            "tool_input": Value::Object(tool_input),
            "tool_response": {},
        });
    }

    if CURSOR_MCP_EVENTS.contains(&event.as_str()) {
        let mut obj = serde_json::Map::new();
        obj.insert("hook_event_name".to_owned(), Value::String(event));
        if let Some(tn) = native_mcp_name(raw.get("mcp_server_name"), raw.get("tool_name")) {
            obj.insert("tool_name".to_owned(), Value::String(tn));
        }
        obj.insert(
            "tool_input".to_owned(),
            match raw.get("tool_input") {
                Some(Value::String(json)) => serde_json::from_str(json).unwrap_or(Value::Null),
                value => value.cloned().unwrap_or(Value::Null),
            },
        );
        obj.insert(
            "tool_response".to_owned(),
            embedded_json(raw.get("result_json")),
        );
        return Value::Object(obj);
    }

    // preToolUse / postToolUse already carry tool_name and tool_input.
    // Do NOT fabricate missing tool_name or tool_input (let malformed payloads fail closed),
    // and only lift tool_output when tool_response is not already present.
    let mut normalised = raw.clone();
    if let Some(obj) = normalised.as_object_mut() {
        if !obj.contains_key("tool_response") {
            if let Some(tool_output) = raw.get("tool_output") {
                if !tool_output.is_null() {
                    obj.insert("tool_response".to_owned(), embedded_json(Some(tool_output)));
                }
            }
        }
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

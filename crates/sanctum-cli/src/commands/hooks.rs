//! `sanctum hooks` — Install or remove hooks for AI coding tools.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use sanctum_types::errors::CliError;

use crate::HooksAction;

/// Run the hooks command.
pub fn run(action: &HooksAction) -> Result<(), CliError> {
    match action {
        HooksAction::Install { tool } => install_hooks(tool),
        HooksAction::Remove { tool } => remove_hooks(tool),
    }
}

/// Tools `sanctum hooks install` understands, in install order for `all`.
pub const SUPPORTED_TOOLS: &[&str] = &["claude", "grok", "cursor"];

fn install_hooks(tool: &str) -> Result<(), CliError> {
    match tool {
        "claude" => install_claude_hooks(),
        "grok" => install_grok_hooks(),
        "cursor" => install_cursor_hooks(),
        "all" => SUPPORTED_TOOLS.iter().try_for_each(|t| install_hooks(t)),
        other => Err(CliError::InvalidArgs(unknown_tool_message(other))),
    }
}

fn remove_hooks(tool: &str) -> Result<(), CliError> {
    match tool {
        "claude" => remove_claude_hooks(),
        "grok" => remove_grok_hooks(),
        "cursor" => remove_cursor_hooks(),
        "all" => SUPPORTED_TOOLS.iter().try_for_each(|t| remove_hooks(t)),
        other => Err(CliError::InvalidArgs(unknown_tool_message(other))),
    }
}

fn unknown_tool_message(other: &str) -> String {
    format!(
        "unknown tool '{other}'. Supported: {}, all",
        SUPPORTED_TOOLS.join(", ")
    )
}

/// The home directory of an agent, e.g. `~/.claude`.
fn agent_home(dir_name: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    Some(home.join(dir_name))
}

fn claude_hooks_dir() -> Option<PathBuf> {
    agent_home(".claude")
}

/// Build the hooks JSON value for Claude Code settings.
///
/// Uses the current Claude Code hooks API format: three-level nesting with
/// event → matcher group → hooks array. Each hook handler specifies
/// `type: "command"` and the command string.
fn build_hooks_json() -> serde_json::Value {
    serde_json::json!({
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": "sanctum hook pre-bash"
                    }
                ]
            },
            {
                "matcher": "Write|Edit|MultiEdit|NotebookEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": "sanctum hook pre-write"
                    }
                ]
            },
            {
                "matcher": "Read",
                "hooks": [
                    {
                        "type": "command",
                        "command": "sanctum hook pre-read"
                    }
                ]
            },
            {
                "matcher": "mcp__.*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "sanctum hook pre-mcp"
                    }
                ]
            }
        ],
        "PostToolUse": [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": "sanctum hook post-bash"
                    }
                ]
            }
        ]
    })
}

/// Returns true if a matcher group contains a Sanctum hook command.
fn is_sanctum_entry(entry: &serde_json::Value) -> bool {
    // Check nested format: entry.hooks[*].command contains "sanctum hook"
    if let Some(hooks_arr) = entry.get("hooks").and_then(|h| h.as_array()) {
        for hook in hooks_arr {
            if let Some(cmd) = hook.get("command").and_then(|c| c.as_str()) {
                if cmd.contains("sanctum hook") {
                    return true;
                }
            }
        }
    }
    // Check flat format: entry.command contains "sanctum hook"
    if let Some(cmd) = entry.get("command").and_then(|c| c.as_str()) {
        if cmd.contains("sanctum hook") {
            return true;
        }
    }
    false
}

/// Merge new Sanctum hooks into existing hooks, preserving non-Sanctum entries.
///
/// For each hook type (e.g. `PreToolUse`, `PostToolUse`):
/// 1. Remove any existing Sanctum entries from the current array.
/// 2. Append the new Sanctum entries.
/// 3. Preserve any non-Sanctum entries and any hook types not in the new hooks.
fn merge_hooks(existing: &serde_json::Value, new_hooks: &serde_json::Value) -> serde_json::Value {
    let mut result = existing.clone();

    let Some(new_obj) = new_hooks.as_object() else {
        return result;
    };

    // Ensure result is an object
    if !result.is_object() {
        return new_hooks.clone();
    }

    for (hook_type, new_entries) in new_obj {
        let Some(new_arr) = new_entries.as_array() else {
            continue;
        };

        // Get existing entries for this hook type, filtering out old Sanctum ones
        let mut merged: Vec<serde_json::Value> = result
            .get(hook_type)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|entry| !is_sanctum_entry(entry))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        // Append new Sanctum entries
        merged.extend(new_arr.iter().cloned());

        result[hook_type] = serde_json::Value::Array(merged);
    }

    result
}

fn install_claude_hooks() -> Result<(), CliError> {
    let hooks_dir = claude_hooks_dir()
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?;

    fs::create_dir_all(&hooks_dir)?;

    let settings_path = hooks_dir.join("settings.json");

    // Read existing settings or create new
    let mut settings: serde_json::Value = if settings_path.exists() {
        let content = fs::read_to_string(&settings_path)?;
        serde_json::from_str(&content).map_err(|e| {
            CliError::InvalidArgs(format!(
                "Failed to parse Claude Code settings.json: {e}. \
                 Please fix the file manually or back it up before retrying."
            ))
        })?
    } else {
        serde_json::json!({})
    };

    // Merge Sanctum hook configuration with any existing hooks
    let new_hooks = build_hooks_json();
    if let Some(existing_hooks) = settings.get("hooks").cloned() {
        settings["hooks"] = merge_hooks(&existing_hooks, &new_hooks);
    } else {
        settings["hooks"] = new_hooks;
    }

    let json_str = serde_json::to_string_pretty(&settings)
        .map_err(|e| CliError::InvalidArgs(format!("Failed to serialize settings: {e}")))?;
    // Atomic write: write to temp file, sync, then rename into place
    let tmp_path = settings_path.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(json_str.as_bytes())?;
        file.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, &settings_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }

    #[allow(clippy::print_stdout)]
    {
        println!("Claude Code hooks installed.");
        println!("  Location: {}", settings_path.display());
        println!("  Hooks will check tool calls against Sanctum policy.");
    }
    Ok(())
}

fn remove_claude_hooks() -> Result<(), CliError> {
    let hooks_dir = claude_hooks_dir()
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?;

    let settings_path = hooks_dir.join("settings.json");

    if !settings_path.exists() {
        #[allow(clippy::print_stdout)]
        {
            println!("No Claude Code hooks found.");
        }
        return Ok(());
    }

    let content = fs::read_to_string(&settings_path)?;
    let mut settings: serde_json::Value = serde_json::from_str(&content).map_err(|e| {
        CliError::InvalidArgs(format!(
            "Failed to parse Claude Code settings.json: {e}. \
                 Please fix the file manually or back it up before retrying."
        ))
    })?;

    // Remove Sanctum entries from hooks, preserving non-Sanctum entries
    if let Some(hooks) = settings.get_mut("hooks").and_then(|h| h.as_object_mut()) {
        let keys: Vec<String> = hooks.keys().cloned().collect();
        for key in keys {
            if let Some(arr) = hooks.get_mut(&key).and_then(|v| v.as_array_mut()) {
                arr.retain(|entry| !is_sanctum_entry(entry));
            }
        }
        // Remove empty hook type arrays
        let empty_keys: Vec<String> = hooks
            .iter()
            .filter(|(_, v)| v.as_array().is_some_and(Vec::is_empty))
            .map(|(k, _)| k.clone())
            .collect();
        for key in empty_keys {
            hooks.remove(&key);
        }
        // If hooks object is now empty, remove it entirely
        if hooks.is_empty() {
            if let Some(obj) = settings.as_object_mut() {
                obj.remove("hooks");
            }
        }
    }

    let json_str = serde_json::to_string_pretty(&settings)
        .map_err(|e| CliError::InvalidArgs(format!("Failed to serialize settings: {e}")))?;
    // Atomic write: write to temp file, sync, then rename into place
    let tmp_path = settings_path.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(json_str.as_bytes())?;
        file.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, &settings_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }

    #[allow(clippy::print_stdout)]
    {
        println!("Claude Code hooks removed.");
    }
    Ok(())
}

/// Write JSON to `path` atomically, creating parent directories.
fn write_json_atomically(path: &std::path::Path, value: &serde_json::Value) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json_str = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::InvalidArgs(format!("Failed to serialize hooks: {e}")))?;
    let tmp_path = path.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(json_str.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

/// Build the hooks JSON value for Grok CLI.
///
/// Grok fires the same `PreToolUse`/`PostToolUse` events as Claude Code but
/// names its tools differently, so each matcher lists both vocabularies. The
/// MCP matcher is the important one: Grok exposes an MCP tool by its qualified
/// `server__tool` name, which Claude Code's `mcp__.*` pattern never matches —
/// without the second alternative, MCP policy simply would not run under Grok.
fn build_grok_hooks_json() -> serde_json::Value {
    let handler = |action: &str| {
        serde_json::json!([{
            "type": "command",
            "command": format!("sanctum hook {action}"),
            "timeout": 10
        }])
    };
    serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "run_terminal_cmd|run_terminal_command|bash|Bash",
                    "hooks": handler("pre-bash")
                },
                {
                    "matcher": "search_replace|create_file|write_file|Write|Edit|MultiEdit|NotebookEdit",
                    "hooks": handler("pre-write")
                },
                {
                    "matcher": "read_file|Read",
                    "hooks": handler("pre-read")
                },
                {
                    "matcher": "mcp__.*|.*__.*|use_tool|search_tool",
                    "hooks": handler("pre-mcp")
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "run_terminal_cmd|run_terminal_command|bash|Bash",
                    "hooks": handler("post-bash")
                }
            ]
        }
    })
}

/// Build the hooks JSON value for Cursor.
///
/// Cursor splits what Claude Code calls `PreToolUse` across per-operation
/// events. Writes are the exception: Cursor has no "before file edit" event, so
/// the write check rides on `preToolUse` filtered to the `Write` tool — the
/// only place in Cursor where a dangerous write can still be stopped.
fn build_cursor_hooks_json() -> serde_json::Value {
    let handler = |action: &str| {
        serde_json::json!([{ "command": format!("sanctum hook {action}") }])
    };
    serde_json::json!({
        "version": 1,
        "hooks": {
            "beforeShellExecution": handler("pre-bash"),
            "afterShellExecution": handler("post-bash"),
            "beforeReadFile": handler("pre-read"),
            "beforeMCPExecution": handler("pre-mcp"),
            "preToolUse": [{
                "matcher": "Write",
                "command": "sanctum hook pre-write"
            }]
        }
    })
}

/// True when a Cursor hook entry invokes Sanctum.
fn is_sanctum_command_entry(entry: &serde_json::Value) -> bool {
    entry
        .get("command")
        .and_then(|c| c.as_str())
        .is_some_and(|cmd| cmd.contains("sanctum hook"))
}

fn install_grok_hooks() -> Result<(), CliError> {
    let path = agent_home(".grok")
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?
        .join("hooks")
        .join("sanctum.json");

    write_json_atomically(&path, &build_grok_hooks_json())?;

    #[allow(clippy::print_stdout)]
    {
        println!("Grok CLI hooks installed.");
        println!("  Location: {}", path.display());
        println!("  Global hooks are always trusted; project hooks need /hooks-trust.");
    }
    Ok(())
}

fn remove_grok_hooks() -> Result<(), CliError> {
    let path = agent_home(".grok")
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?
        .join("hooks")
        .join("sanctum.json");

    #[allow(clippy::print_stdout)]
    {
        if path.exists() {
            fs::remove_file(&path)?;
            println!("Grok CLI hooks removed.");
        } else {
            println!("No Grok CLI hooks found.");
        }
    }
    Ok(())
}

fn install_cursor_hooks() -> Result<(), CliError> {
    let path = agent_home(".cursor")
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?
        .join("hooks.json");

    let new_hooks = build_cursor_hooks_json();
    let merged = if path.exists() {
        let content = fs::read_to_string(&path)?;
        let existing: serde_json::Value = serde_json::from_str(&content).map_err(|e| {
            CliError::InvalidArgs(format!(
                "Failed to parse Cursor hooks.json: {e}. \
                 Please fix the file manually or back it up before retrying."
            ))
        })?;
        let mut merged = existing.clone();
        merged["version"] = new_hooks["version"].clone();
        let existing_hooks = existing
            .get("hooks")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        merged["hooks"] = merge_cursor_hooks(&existing_hooks, &new_hooks["hooks"]);
        merged
    } else {
        new_hooks
    };

    write_json_atomically(&path, &merged)?;

    #[allow(clippy::print_stdout)]
    {
        println!("Cursor hooks installed.");
        println!("  Location: {}", path.display());
        println!("  Restart Cursor (or reload the window) to pick them up.");
    }
    Ok(())
}

/// Merge Sanctum's Cursor hook entries into an existing `hooks` object,
/// replacing Sanctum's own entries and preserving everyone else's.
fn merge_cursor_hooks(
    existing: &serde_json::Value,
    new_hooks: &serde_json::Value,
) -> serde_json::Value {
    let mut result = existing.clone();
    if !result.is_object() {
        return new_hooks.clone();
    }
    let Some(new_obj) = new_hooks.as_object() else {
        return result;
    };

    for (event, new_entries) in new_obj {
        let Some(new_arr) = new_entries.as_array() else {
            continue;
        };
        let mut merged: Vec<serde_json::Value> = result
            .get(event)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|entry| !is_sanctum_command_entry(entry))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        merged.extend(new_arr.iter().cloned());
        result[event] = serde_json::Value::Array(merged);
    }
    result
}

fn remove_cursor_hooks() -> Result<(), CliError> {
    let path = agent_home(".cursor")
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?
        .join("hooks.json");

    if !path.exists() {
        #[allow(clippy::print_stdout)]
        {
            println!("No Cursor hooks found.");
        }
        return Ok(());
    }

    let content = fs::read_to_string(&path)?;
    let mut settings: serde_json::Value = serde_json::from_str(&content).map_err(|e| {
        CliError::InvalidArgs(format!(
            "Failed to parse Cursor hooks.json: {e}. \
             Please fix the file manually or back it up before retrying."
        ))
    })?;

    if let Some(hooks) = settings.get_mut("hooks").and_then(|h| h.as_object_mut()) {
        let events: Vec<String> = hooks.keys().cloned().collect();
        for event in events {
            if let Some(arr) = hooks.get_mut(&event).and_then(|v| v.as_array_mut()) {
                arr.retain(|entry| !is_sanctum_command_entry(entry));
            }
        }
        let empty: Vec<String> = hooks
            .iter()
            .filter(|(_, v)| v.as_array().is_some_and(Vec::is_empty))
            .map(|(k, _)| k.clone())
            .collect();
        for event in empty {
            hooks.remove(&event);
        }
    }

    write_json_atomically(&path, &settings)?;

    #[allow(clippy::print_stdout)]
    {
        println!("Cursor hooks removed.");
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hooks_json_has_correct_structure() {
        let hooks = build_hooks_json();

        // Check PreToolUse
        let pre = hooks.get("PreToolUse").expect("should have PreToolUse");
        let pre_arr = pre.as_array().expect("PreToolUse should be array");
        assert_eq!(pre_arr.len(), 4);

        // Bash hook — nested format with type: "command"
        assert_eq!(pre_arr[0]["matcher"], "Bash");
        let bash_hooks = pre_arr[0]["hooks"].as_array().expect("hooks array");
        assert_eq!(bash_hooks.len(), 1);
        assert_eq!(bash_hooks[0]["type"], "command");
        assert_eq!(bash_hooks[0]["command"], "sanctum hook pre-bash");

        // Write|Edit|MultiEdit hook
        assert_eq!(pre_arr[1]["matcher"], "Write|Edit|MultiEdit|NotebookEdit");
        let write_hooks = pre_arr[1]["hooks"].as_array().expect("hooks array");
        assert_eq!(write_hooks.len(), 1);
        assert_eq!(write_hooks[0]["type"], "command");
        assert_eq!(write_hooks[0]["command"], "sanctum hook pre-write");

        // Read hook
        assert_eq!(pre_arr[2]["matcher"], "Read");
        let read_hooks = pre_arr[2]["hooks"].as_array().expect("hooks array");
        assert_eq!(read_hooks.len(), 1);
        assert_eq!(read_hooks[0]["type"], "command");
        assert_eq!(read_hooks[0]["command"], "sanctum hook pre-read");

        // MCP hook — regex pattern for mcp__* tools
        assert_eq!(pre_arr[3]["matcher"], "mcp__.*");
        let mcp_hooks = pre_arr[3]["hooks"].as_array().expect("hooks array");
        assert_eq!(mcp_hooks.len(), 1);
        assert_eq!(mcp_hooks[0]["type"], "command");
        assert_eq!(mcp_hooks[0]["command"], "sanctum hook pre-mcp");

        // Check PostToolUse
        let post = hooks.get("PostToolUse").expect("should have PostToolUse");
        let post_arr = post.as_array().expect("PostToolUse should be array");
        assert_eq!(post_arr.len(), 1);

        assert_eq!(post_arr[0]["matcher"], "Bash");
        let post_bash_hooks = post_arr[0]["hooks"].as_array().expect("hooks array");
        assert_eq!(post_bash_hooks.len(), 1);
        assert_eq!(post_bash_hooks[0]["type"], "command");
        assert_eq!(post_bash_hooks[0]["command"], "sanctum hook post-bash");
    }

    #[test]
    fn hooks_json_no_old_firewall_command() {
        let hooks = build_hooks_json();
        let serialized = serde_json::to_string(&hooks).expect("should serialize");
        assert!(!serialized.contains("firewall"));
        assert!(!serialized.contains("--tool"));
    }

    #[test]
    fn hooks_json_uses_nested_format_with_type_field() {
        let hooks = build_hooks_json();
        let serialized = serde_json::to_string(&hooks).expect("should serialize");
        // Every hook handler must have a "type" field
        assert!(serialized.contains(r#""type":"command"#));
        // Must NOT have top-level "command" keys (flat format)
        // In the correct nested format, "command" only appears inside
        // a handler object that also has "type"
        let pre = hooks.get("PreToolUse").expect("PreToolUse");
        for matcher_group in pre.as_array().expect("array") {
            // Each matcher group must have a "hooks" array, not a direct "command"
            assert!(
                matcher_group.get("hooks").is_some(),
                "matcher group missing 'hooks' array: {matcher_group}"
            );
            assert!(
                matcher_group.get("command").is_none(),
                "matcher group has flat 'command' key (deprecated format): {matcher_group}"
            );
        }
    }

    #[test]
    fn install_writes_correct_json_structure() {
        let dir = tempfile::tempdir().expect("should create tempdir");
        let settings_path = dir.path().join("settings.json");

        // Simulate install by building and writing (no existing hooks)
        let mut settings = serde_json::json!({});
        let new_hooks = build_hooks_json();
        settings["hooks"] = new_hooks;

        let json_str = serde_json::to_string_pretty(&settings).expect("should serialize");
        fs::write(&settings_path, &json_str).expect("should write");

        // Read back and verify nested format
        let content = fs::read_to_string(&settings_path).expect("should read");
        let parsed: serde_json::Value = serde_json::from_str(&content).expect("should parse JSON");

        let hooks = parsed.get("hooks").expect("should have hooks key");
        let pre = hooks
            .get("PreToolUse")
            .expect("should have PreToolUse")
            .as_array()
            .expect("PreToolUse should be array");

        assert_eq!(pre.len(), 4);
        // Verify nested format: command is inside hooks[0], not at top level
        assert_eq!(pre[0]["hooks"][0]["command"], "sanctum hook pre-bash");
        assert_eq!(pre[0]["hooks"][0]["type"], "command");
        assert_eq!(pre[1]["hooks"][0]["command"], "sanctum hook pre-write");
        assert_eq!(pre[1]["matcher"], "Write|Edit|MultiEdit|NotebookEdit");
        assert_eq!(pre[2]["hooks"][0]["command"], "sanctum hook pre-read");
        assert_eq!(pre[3]["hooks"][0]["command"], "sanctum hook pre-mcp");
        assert_eq!(pre[3]["matcher"], "mcp__.*");

        let post = hooks
            .get("PostToolUse")
            .expect("should have PostToolUse")
            .as_array()
            .expect("PostToolUse should be array");

        assert_eq!(post.len(), 1);
        assert_eq!(post[0]["hooks"][0]["command"], "sanctum hook post-bash");
        assert_eq!(post[0]["hooks"][0]["type"], "command");
    }

    #[test]
    fn install_preserves_existing_settings() {
        let dir = tempfile::tempdir().expect("should create tempdir");
        let settings_path = dir.path().join("settings.json");

        // Write some existing settings
        let existing = serde_json::json!({
            "apiKey": "test-key",
            "model": "claude-4"
        });
        let json_str = serde_json::to_string_pretty(&existing).expect("should serialize");
        fs::write(&settings_path, &json_str).expect("should write");

        // Simulate install on existing file
        let content = fs::read_to_string(&settings_path).expect("should read");
        let mut settings: serde_json::Value = serde_json::from_str(&content).expect("should parse");
        let new_hooks = build_hooks_json();
        if let Some(existing_hooks) = settings.get("hooks").cloned() {
            settings["hooks"] = merge_hooks(&existing_hooks, &new_hooks);
        } else {
            settings["hooks"] = new_hooks;
        }

        let json_str = serde_json::to_string_pretty(&settings).expect("should serialize");
        fs::write(&settings_path, &json_str).expect("should write");

        // Read back and verify existing settings are preserved
        let content = fs::read_to_string(&settings_path).expect("should read");
        let parsed: serde_json::Value = serde_json::from_str(&content).expect("should parse");

        assert_eq!(parsed["apiKey"], "test-key");
        assert_eq!(parsed["model"], "claude-4");
        assert!(parsed.get("hooks").is_some());
    }

    #[test]
    fn install_merges_with_existing_hooks() {
        let existing_hooks = serde_json::json!({
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "my-custom-linter check"
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "Write",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "my-formatter format"
                        }
                    ]
                }
            ]
        });

        let new_hooks = build_hooks_json();
        let merged = merge_hooks(&existing_hooks, &new_hooks);

        // Custom hooks should be preserved
        let pre = merged["PreToolUse"].as_array().expect("PreToolUse array");
        // Custom linter + 4 sanctum hooks = 5
        assert_eq!(pre.len(), 5);
        assert_eq!(pre[0]["hooks"][0]["command"], "my-custom-linter check");

        let post = merged["PostToolUse"].as_array().expect("PostToolUse array");
        // Custom formatter + 1 sanctum hook = 2
        assert_eq!(post.len(), 2);
        assert_eq!(post[0]["hooks"][0]["command"], "my-formatter format");
    }

    #[test]
    fn install_replaces_old_sanctum_hooks() {
        // Simulate existing settings that already have old Sanctum hooks
        let existing_hooks = serde_json::json!({
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "my-custom-linter check"
                        }
                    ]
                },
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "sanctum hook pre-bash"
                        }
                    ]
                }
            ]
        });

        let new_hooks = build_hooks_json();
        let merged = merge_hooks(&existing_hooks, &new_hooks);

        let pre = merged["PreToolUse"].as_array().expect("PreToolUse array");
        // Custom linter (1) + new sanctum hooks (4) = 5
        // The old sanctum hook should have been removed before adding new ones
        assert_eq!(pre.len(), 5);
        assert_eq!(pre[0]["hooks"][0]["command"], "my-custom-linter check");

        // Count sanctum entries -- should be exactly the new set (4)
        let sanctum_count = pre.iter().filter(|e| is_sanctum_entry(e)).count();
        assert_eq!(sanctum_count, 4);
    }

    #[test]
    fn remove_preserves_non_sanctum_hooks() {
        let settings = serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "my-custom-linter check"
                            }
                        ]
                    },
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sanctum hook pre-bash"
                            }
                        ]
                    }
                ]
            }
        });

        let dir = tempfile::tempdir().expect("should create tempdir");
        let settings_path = dir.path().join("settings.json");
        let json_str = serde_json::to_string_pretty(&settings).expect("should serialize");
        fs::write(&settings_path, &json_str).expect("should write");

        // Simulate remove logic
        let content = fs::read_to_string(&settings_path).expect("should read");
        let mut parsed: serde_json::Value = serde_json::from_str(&content).expect("should parse");

        if let Some(hooks) = parsed.get_mut("hooks").and_then(|h| h.as_object_mut()) {
            let keys: Vec<String> = hooks.keys().cloned().collect();
            for key in keys {
                if let Some(arr) = hooks.get_mut(&key).and_then(|v| v.as_array_mut()) {
                    arr.retain(|entry| !is_sanctum_entry(entry));
                }
            }
        }

        // Custom hook should still be there
        let pre = parsed["hooks"]["PreToolUse"]
            .as_array()
            .expect("PreToolUse array");
        assert_eq!(pre.len(), 1);
        assert_eq!(pre[0]["hooks"][0]["command"], "my-custom-linter check");
    }

    // ---- Grok hooks ----

    #[test]
    fn grok_hooks_cover_every_handler() {
        let hooks = build_grok_hooks_json();
        let commands: Vec<String> = ["PreToolUse", "PostToolUse"]
            .iter()
            .flat_map(|event| {
                hooks["hooks"][event]
                    .as_array()
                    .expect("event array")
                    .iter()
                    .flat_map(|group| {
                        group["hooks"]
                            .as_array()
                            .expect("handler array")
                            .iter()
                            .map(|h| h["command"].as_str().expect("command").to_owned())
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        for action in ["pre-bash", "pre-write", "pre-read", "pre-mcp", "post-bash"] {
            assert!(
                commands.contains(&format!("sanctum hook {action}")),
                "Grok hooks must register {action}"
            );
        }
    }

    #[test]
    fn grok_matchers_use_grok_tool_names() {
        let hooks = build_grok_hooks_json();
        let pre = hooks["hooks"]["PreToolUse"]
            .as_array()
            .expect("PreToolUse array");
        let matchers: Vec<&str> = pre
            .iter()
            .map(|g| g["matcher"].as_str().expect("matcher"))
            .collect();

        assert!(matchers.iter().any(|m| m.contains("run_terminal_cmd")));
        assert!(matchers.iter().any(|m| m.contains("read_file")));
        assert!(matchers.iter().any(|m| m.contains("search_replace")));
        // Grok names MCP tools `server__tool`, with no `mcp__` prefix.
        assert!(
            matchers.iter().any(|m| m.contains(".*__.*")),
            "MCP matcher must cover Grok's qualified server__tool names"
        );
    }

    // ---- Cursor hooks ----

    #[test]
    fn cursor_hooks_declare_version_and_every_handler() {
        let hooks = build_cursor_hooks_json();
        assert_eq!(hooks["version"], 1);

        for (event, action) in [
            ("beforeShellExecution", "pre-bash"),
            ("afterShellExecution", "post-bash"),
            ("beforeReadFile", "pre-read"),
            ("beforeMCPExecution", "pre-mcp"),
        ] {
            let entries = hooks["hooks"][event].as_array().expect("event array");
            assert_eq!(entries[0]["command"], format!("sanctum hook {action}"));
        }
        // Cursor has no before-edit event; writes are gated via preToolUse.
        let pre_tool = hooks["hooks"]["preToolUse"]
            .as_array()
            .expect("preToolUse array");
        assert_eq!(pre_tool[0]["matcher"], "Write");
        assert_eq!(pre_tool[0]["command"], "sanctum hook pre-write");
    }

    #[test]
    fn cursor_install_preserves_foreign_hooks() {
        let existing = serde_json::json!({
            "beforeShellExecution": [{ "command": "my-audit-log" }],
            "stop": [{ "command": "notify-me" }]
        });
        let merged = merge_cursor_hooks(&existing, &build_cursor_hooks_json()["hooks"]);

        let shell = merged["beforeShellExecution"]
            .as_array()
            .expect("shell array");
        assert_eq!(shell.len(), 2, "foreign hook must survive alongside ours");
        assert_eq!(shell[0]["command"], "my-audit-log");
        assert_eq!(shell[1]["command"], "sanctum hook pre-bash");
        assert_eq!(merged["stop"][0]["command"], "notify-me");
    }

    #[test]
    fn cursor_reinstall_does_not_duplicate_sanctum_hooks() {
        let new_hooks = build_cursor_hooks_json();
        let once = merge_cursor_hooks(&serde_json::json!({}), &new_hooks["hooks"]);
        let twice = merge_cursor_hooks(&once, &new_hooks["hooks"]);
        assert_eq!(
            twice["beforeShellExecution"]
                .as_array()
                .expect("shell array")
                .len(),
            1
        );
    }

    #[test]
    fn unknown_tool_names_the_supported_set() {
        let err = install_hooks("emacs").expect_err("unknown tool must error");
        let message = err.to_string();
        for tool in SUPPORTED_TOOLS {
            assert!(message.contains(tool), "error should list {tool}");
        }
    }
}

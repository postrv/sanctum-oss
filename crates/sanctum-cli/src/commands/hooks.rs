//! `sanctum hooks` — Install or remove hooks for AI coding tools.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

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
pub const SUPPORTED_TOOLS: &[&str] = &[
    "claude", "grok", "cursor", "codex", "gemini", "windsurf", "opencode", "cline",
];

fn install_hooks(tool: &str) -> Result<(), CliError> {
    match tool {
        "claude" => install_claude_hooks(),
        "grok" => install_grok_hooks(),
        "cursor" => install_cursor_hooks(),
        "codex" => install_client_hooks("codex", ".codex", "hooks.json"),
        "gemini" => install_client_hooks("gemini", ".gemini", "settings.json"),
        "windsurf" => install_windsurf_hooks(),
        "opencode" => super::agent_adapters::install_opencode(),
        "cline" => super::agent_adapters::install_cline(),
        "all" => SUPPORTED_TOOLS.iter().try_for_each(|t| install_hooks(t)),
        other => Err(CliError::InvalidArgs(unknown_tool_message(other))),
    }
}

fn remove_hooks(tool: &str) -> Result<(), CliError> {
    match tool {
        "claude" => remove_claude_hooks(),
        "grok" => remove_grok_hooks(),
        "cursor" => remove_cursor_hooks(),
        "codex" => remove_generic_agent_hooks("Codex CLI", ".codex", "hooks.json"),
        "gemini" => remove_generic_agent_hooks("Gemini CLI", ".gemini", "settings.json"),
        "windsurf" => remove_generic_agent_hooks("Windsurf", ".codeium/windsurf", "hooks.json"),
        "opencode" => super::agent_adapters::remove_opencode(),
        "cline" => super::agent_adapters::remove_cline(),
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

/// Resolve the sanctum hook command string. Uses the running binary's absolute path
/// when available in production (prevents exit-127 fail-open in GUI apps with restricted PATH),
/// and `"sanctum"` in unit tests for deterministic assertions.
fn hook_command(action: &str) -> String {
    if let Some(path) = hook_executable() {
        #[cfg(unix)]
        if let Ok(quoted) = shlex::try_quote(&path) {
            return format!("{quoted} hook {action}");
        }
        #[cfg(windows)]
        return format!("\"{path}\" hook {action}");
    }
    format!("sanctum hook {action}")
}

fn hook_executable() -> Option<String> {
    if cfg!(test) {
        return None;
    }
    std::env::current_exe()
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

/// The home directory of an agent, e.g. `~/.claude` (cross-platform: `HOME` or `USERPROFILE`).
fn agent_home(dir_name: &str) -> Option<PathBuf> {
    if dir_name == ".codex" {
        if let Some(dir) = std::env::var_os("CODEX_HOME").filter(|p| !p.is_empty()) {
            return Some(PathBuf::from(dir));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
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
                        "command": hook_command("pre-bash")
                    }
                ]
            },
            {
                "matcher": "Write|Edit|MultiEdit|NotebookEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_command("pre-write")
                    }
                ]
            },
            {
                "matcher": "Read|Grep|Glob",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_command("pre-read")
                    }
                ]
            },
            {
                "matcher": "mcp__.*",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_command("pre-mcp")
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
                        "command": hook_command("post-bash")
                    }
                ]
            },
            {
                "matcher": "mcp__.*",
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_command("post-mcp")
                    }
                ]
            }
        ]
    })
}

fn is_sanctum_command(command: &str) -> bool {
    // Match the executable and arguments we register, including installations
    // whose executable path needs shell quoting. Leave composed user commands alone.
    let Some(words) = shlex::split(command) else {
        return false;
    };
    let [binary, hook, action, rest @ ..] = words.as_slice() else {
        return false;
    };
    matches!(
        binary.rsplit(['/', '\\']).next(),
        Some("sanctum" | "sanctum.exe")
    ) && hook == "hook"
        && matches!(
            action.as_str(),
            "pre-bash"
                | "pre-patch"
                | "pre-read"
                | "pre-write"
                | "pre-mcp"
                | "post-bash"
                | "post-mcp"
        )
        && (rest.is_empty()
            || matches!(rest, [flag, client] if flag == "--harness" && SUPPORTED_TOOLS.contains(&client.as_str())))
}

/// Strip ONLY Sanctum hook handlers from a matcher group, preserving co-located user hooks!
/// Returns `None` if the matcher group has no non-Sanctum hooks remaining.
fn strip_sanctum_from_entry(entry: &serde_json::Value) -> Option<serde_json::Value> {
    if let Some(cmd) = entry.get("command").and_then(|c| c.as_str()) {
        if is_sanctum_command(cmd) {
            return None;
        }
    }
    if let Some(hooks_arr) = entry.get("hooks").and_then(|h| h.as_array()) {
        let kept: Vec<serde_json::Value> = hooks_arr
            .iter()
            .filter(|h| {
                !h.get("command")
                    .and_then(|c| c.as_str())
                    .is_some_and(is_sanctum_command)
            })
            .cloned()
            .collect();
        if kept.is_empty() {
            return None;
        }
        let mut updated = entry.clone();
        if let Some(obj) = updated.as_object_mut() {
            obj.insert("hooks".to_owned(), serde_json::Value::Array(kept));
        }
        return Some(updated);
    }
    Some(entry.clone())
}

/// Returns true if a matcher group contains a Sanctum hook command.
#[cfg(test)]
fn is_sanctum_entry(entry: &serde_json::Value) -> bool {
    strip_sanctum_from_entry(entry).is_none()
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

        // Get existing entries for this hook type, stripping ONLY Sanctum hooks while preserving co-located user hooks!
        let mut merged: Vec<serde_json::Value> = result
            .get(hook_type)
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(strip_sanctum_from_entry).collect())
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

    let new_hooks = build_hooks_json();
    let mut settings = read_settings(&settings_path, &new_hooks)?;
    settings["hooks"] = merge_hooks(&settings["hooks"], &new_hooks);

    write_json_atomically(&settings_path, &settings)?;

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
                *arr = arr.iter().filter_map(strip_sanctum_from_entry).collect();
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

    write_json_atomically(&settings_path, &settings)?;

    #[allow(clippy::print_stdout)]
    {
        println!("Claude Code hooks removed.");
    }
    Ok(())
}

/// Write JSON to `path` atomically with symlink protection and owner-only permissions.
fn write_json_atomically(
    path: &std::path::Path,
    value: &serde_json::Value,
) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut json_str = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::InvalidArgs(format!("Failed to serialize hooks: {e}")))?;
    json_str.push('\n');
    let nonce =
        sanctum_types::auth::generate_token().unwrap_or_else(|_| std::process::id().to_string());
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("hooks"),
        &nonce[..12.min(nonce.len())]
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut file = sanctum_types::fs_safety::safe_create_exclusive(&tmp_path)?;
        file.write_all(json_str.as_bytes())?;
        file.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

// Grok 1.0.70 treats ordinary command failures as an allow. Exit 2 is its
// documented, explicit denial. Preserve successful decision JSON on stdout.
fn grok_handler(action: &str) -> serde_json::Value {
    #[cfg(windows)]
    if action.starts_with("pre-") {
        let binary = hook_executable().unwrap_or_else(|| "sanctum".to_owned());
        return grok_windows_pre_handler(action, &binary);
    }
    let fallback = if action.starts_with("pre-") {
        " || exit 2"
    } else {
        ""
    };
    let command = format!("{} --harness grok{fallback}", hook_command(action));
    let mut entry = serde_json::json!({ "type": "command", "command": command, "timeout": 10 });
    if action.starts_with("pre-") {
        entry["failClosed"] = true.into();
    }
    serde_json::json!([entry])
}

#[cfg(any(windows, test))]
fn grok_windows_pre_handler(action: &str, binary: &str) -> serde_json::Value {
    // An explicit argument array selects a single shell implementation even
    // when Grok has detected Git Bash. Keep the absolute binary path as data.
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let shell = std::path::PathBuf::from(system_root)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = format!(
        "try {{ & $env:SANCTUM_HOOK_BINARY hook {action} --harness grok; if ($LASTEXITCODE -ne 0) {{ exit 2 }} }} catch {{ [Console]::Error.WriteLine('Sanctum hook unavailable'); exit 2 }}"
    );
    serde_json::json!([{
        "type": "command", "command": shell, "timeout": 10, "failClosed": true,
        "args": ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        "env": { "SANCTUM_HOOK_BINARY": binary }
    }])
}

/// Build the hooks JSON value for Grok CLI.
///
/// Grok fires the same `PreToolUse`/`PostToolUse` events as Claude Code but
/// names its tools differently, so each matcher lists both vocabularies. The
/// MCP matcher is the important one: Grok exposes an MCP tool by its qualified
/// `server__tool` name, which Claude Code's `mcp__.*` pattern never matches —
/// without the second alternative, MCP policy simply would not run under Grok.
fn build_grok_hooks_json() -> serde_json::Value {
    serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "run_terminal_cmd|run_terminal_command|bash|Bash",
                    "hooks": grok_handler("pre-bash")
                },
                {
                    "matcher": "search_replace|create_file|write_file|write|Write|Edit|MultiEdit|NotebookEdit",
                    "hooks": grok_handler("pre-write")
                },
                {
                    "matcher": "read_file|Read",
                    "hooks": grok_handler("pre-read")
                },
                {
                    "matcher": "mcp__.*|.*__.*|use_tool|search_tool",
                    "hooks": grok_handler("pre-mcp")
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "run_terminal_cmd|run_terminal_command|bash|Bash",
                    "hooks": grok_handler("post-bash")
                },
                {
                    "matcher": "mcp__.*|.*__.*|use_tool",
                    "hooks": grok_handler("post-mcp")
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
    let permission =
        |action: &str| serde_json::json!([{ "command": hook_command(action), "failClosed": true }]);
    serde_json::json!({
        "version": 1,
        "hooks": {
            "beforeShellExecution": permission("pre-bash"),
            "afterShellExecution": [{ "command": hook_command("post-bash") }],
            "beforeReadFile": permission("pre-read"),
            "beforeTabFileRead": permission("pre-read"),
            "beforeMCPExecution": permission("pre-mcp"),
            "postToolUse": [{
                "matcher": "^MCP:",
                "command": hook_command("post-mcp --harness cursor"),
                "failClosed": true
            }],
            "preToolUse": [{
                "matcher": "Write|Edit|StrReplace|MultiEdit|Delete|EditNotebook",
                "command": hook_command("pre-write"),
                "failClosed": true
            }]
        }
    })
}

/// True when a Cursor hook entry invokes Sanctum.
fn is_sanctum_command_entry(entry: &serde_json::Value) -> bool {
    entry
        .get("command")
        .and_then(|c| c.as_str())
        .is_some_and(is_sanctum_command)
}

fn build_client_hooks(client: &str) -> serde_json::Value {
    let matcher = |tools: &str, action: &str| {
        serde_json::json!({"matcher": tools, "hooks": [{
            "type": "command", "command": hook_command(&format!("{action} --harness {client}"))
        }]})
    };
    if client == "gemini" {
        serde_json::json!({
            "BeforeTool": [
                matcher("^run_shell_command$", "pre-bash"),
                matcher("^read_file$", "pre-read"),
                matcher("^(write_file|replace)$", "pre-write"),
                matcher("^mcp_", "pre-mcp")
            ],
            "AfterTool": [matcher("^run_shell_command$", "post-bash")]
        })
    } else {
        serde_json::json!({
            "PreToolUse": [
                matcher("^Bash$", "pre-bash"),
                matcher("^apply_patch$", "pre-patch"),
                matcher("^mcp__", "pre-mcp")
            ],
            "PostToolUse": [matcher("^Bash$", "post-bash")]
        })
    }
}

fn read_settings(
    path: &Path,
    registration: &serde_json::Value,
) -> Result<serde_json::Value, CliError> {
    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(serde_json::json!({})),
        Err(e) => return Err(e.into()),
    };
    let settings: serde_json::Value = serde_json::from_str(&content).map_err(|e| {
        CliError::InvalidArgs(format!("invalid settings in {}: {e}", path.display()))
    })?;
    let invalid_hooks = settings.get("hooks").is_some_and(|hooks| {
        !hooks.is_object()
            || registration.as_object().is_some_and(|events| {
                events
                    .keys()
                    .any(|event| hooks.get(event).is_some_and(|v| !v.is_array()))
            })
    });
    if !settings.is_object() || invalid_hooks {
        return Err(CliError::InvalidArgs(format!(
            "invalid hook configuration in {}",
            path.display()
        )));
    }
    Ok(settings)
}

fn install_client_hooks(client: &str, dir_name: &str, file_name: &str) -> Result<(), CliError> {
    let path = agent_home(dir_name)
        .ok_or_else(|| CliError::InvalidArgs("could not determine home directory".to_owned()))?
        .join(file_name);
    let hooks = build_client_hooks(client);
    let mut settings = read_settings(&path, &hooks)?;
    settings["hooks"] = merge_hooks(&settings["hooks"], &hooks);
    write_json_atomically(&path, &settings)?;
    #[allow(clippy::print_stdout)]
    {
        println!("Installed {client} hook definitions in {}", path.display());
        if client == "codex" {
            println!("Review and trust the hook definitions in Codex before using them.");
        }
    }
    Ok(())
}

fn remove_generic_agent_hooks(
    display_name: &str,
    dir_name: &str,
    file_name: &str,
) -> Result<(), CliError> {
    let path = agent_home(dir_name)
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?
        .join(file_name);

    if !path.exists() {
        #[allow(clippy::print_stdout)]
        {
            println!("No {display_name} hooks found.");
        }
        return Ok(());
    }
    let content = fs::read_to_string(&path)?;
    let mut payload: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| CliError::InvalidArgs(format!("Failed to parse {}: {e}", path.display())))?;
    if let Some(hooks) = payload.get_mut("hooks").and_then(|h| h.as_object_mut()) {
        for arr in hooks.values_mut().filter_map(|v| v.as_array_mut()) {
            *arr = arr.iter().filter_map(strip_sanctum_from_entry).collect();
        }
    }
    write_json_atomically(&path, &payload)?;
    #[allow(clippy::print_stdout)]
    {
        println!("{display_name} hooks removed.");
    }
    Ok(())
}

fn build_windsurf_hooks() -> serde_json::Value {
    serde_json::json!({
        "hooks": {
            "pre_run_command": [{ "command": hook_command("pre-bash") }],
            "post_run_command": [{ "command": hook_command("post-bash") }],
            "pre_read_code": [{ "command": hook_command("pre-read") }],
            "pre_write_code": [{ "command": hook_command("pre-write") }],
            "pre_mcp_tool_use": [{ "command": hook_command("pre-mcp") }],
            "post_mcp_tool_use": [{ "command": hook_command("post-mcp") }]
        }
    })
}

fn install_windsurf_hooks() -> Result<(), CliError> {
    let path = agent_home(".codeium")
        .ok_or_else(|| CliError::InvalidArgs("could not determine HOME directory".to_string()))?
        .join("windsurf")
        .join("hooks.json");

    let windsurf_hooks = build_windsurf_hooks();
    let merged = if path.exists() {
        let mut existing = read_settings(&path, &windsurf_hooks["hooks"])?;
        let existing_hooks = existing
            .get("hooks")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        existing["hooks"] = merge_cursor_hooks(&existing_hooks, &windsurf_hooks["hooks"]);
        existing
    } else {
        windsurf_hooks
    };
    write_json_atomically(&path, &merged)?;
    #[allow(clippy::print_stdout)]
    {
        println!("Windsurf hooks installed.");
        println!("  Location: {}", path.display());
    }
    Ok(())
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
        println!("  Review this workspace, then grant folder trust in Grok to activate hooks.");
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
        let existing = read_settings(&path, &new_hooks["hooks"])?;
        let mut merged = existing.clone();
        if merged.get("version").is_none() {
            merged["version"] = new_hooks["version"].clone();
        }
        let mut existing_hooks = existing
            .get("hooks")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        // Older installs scanned the observational event. Remove our old
        // command while preserving other tools subscribed to that event.
        if let Some(entries) = existing_hooks
            .get_mut("afterMCPExecution")
            .and_then(serde_json::Value::as_array_mut)
        {
            entries.retain(|entry| !is_sanctum_command_entry(entry));
        }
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

/// Check that each expected event still invokes the registered handler.
pub(super) fn registration_present(client: &str) -> bool {
    let (dir, file, expected) = match client {
        "claude" => (".claude", "settings.json", build_hooks_json()),
        "grok" => (
            ".grok",
            "hooks/sanctum.json",
            build_grok_hooks_json()["hooks"].clone(),
        ),
        "cursor" => (
            ".cursor",
            "hooks.json",
            build_cursor_hooks_json()["hooks"].clone(),
        ),
        "gemini" => (".gemini", "settings.json", build_client_hooks(client)),
        "codex" => (".codex", "hooks.json", build_client_hooks(client)),
        "windsurf" => (
            ".codeium/windsurf",
            "hooks.json",
            build_windsurf_hooks()["hooks"].clone(),
        ),
        _ => return false,
    };
    let Some(path) = agent_home(dir).map(|dir| dir.join(file)) else {
        return false;
    };
    let Ok(settings) = read_settings(&path, &expected) else {
        return false;
    };
    contains_registration(&settings["hooks"], &expected)
}

fn contains_registration(actual: &serde_json::Value, expected: &serde_json::Value) -> bool {
    match expected {
        serde_json::Value::Object(fields) => fields
            .iter()
            .all(|(k, v)| actual.get(k).is_some_and(|a| contains_registration(a, v))),
        serde_json::Value::Array(items) => actual.as_array().is_some_and(|arr| {
            items
                .iter()
                .all(|v| arr.iter().any(|a| contains_registration(a, v)))
        }),
        value => actual == value,
    }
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

        // Read|Grep|Glob hook
        assert_eq!(pre_arr[2]["matcher"], "Read|Grep|Glob");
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

        // Check PostToolUse (post-bash + post-mcp)
        let post = hooks.get("PostToolUse").expect("should have PostToolUse");
        let post_arr = post.as_array().expect("PostToolUse should be array");
        assert_eq!(post_arr.len(), 2);

        assert_eq!(post_arr[0]["matcher"], "Bash");
        let post_bash_hooks = post_arr[0]["hooks"].as_array().expect("hooks array");
        assert_eq!(post_bash_hooks.len(), 1);
        assert_eq!(post_bash_hooks[0]["type"], "command");
        assert_eq!(post_bash_hooks[0]["command"], "sanctum hook post-bash");

        assert_eq!(post_arr[1]["matcher"], "mcp__.*");
        let post_mcp_hooks = post_arr[1]["hooks"].as_array().expect("hooks array");
        assert_eq!(post_mcp_hooks.len(), 1);
        assert_eq!(post_mcp_hooks[0]["type"], "command");
        assert_eq!(post_mcp_hooks[0]["command"], "sanctum hook post-mcp");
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

        assert_eq!(post.len(), 2);
        assert_eq!(post[0]["hooks"][0]["command"], "sanctum hook post-bash");
        assert_eq!(post[0]["hooks"][0]["type"], "command");
        assert_eq!(post[1]["hooks"][0]["command"], "sanctum hook post-mcp");
        assert_eq!(post[1]["matcher"], "mcp__.*");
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
        // Custom formatter + 2 sanctum hooks (post-bash + post-mcp) = 3
        assert_eq!(post.len(), 3);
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
        for (event, actions) in [
            (
                "PreToolUse",
                ["pre-bash", "pre-write", "pre-read", "pre-mcp"].as_slice(),
            ),
            ("PostToolUse", ["post-bash", "post-mcp"].as_slice()),
        ] {
            let groups = hooks["hooks"][event].as_array().unwrap();
            assert_eq!(groups.len(), actions.len());
            for (group, action) in groups.iter().zip(actions) {
                let entries = group["hooks"].as_array().unwrap();
                assert_eq!(entries.len(), 1);
                let entry = &entries[0];
                assert_eq!(
                    entry["failClosed"].as_bool(),
                    (event == "PreToolUse").then_some(true)
                );
                if cfg!(windows) && event == "PreToolUse" {
                    assert_eq!(entry["env"]["SANCTUM_HOOK_BINARY"], "sanctum");
                    assert!(entry["args"][4]
                        .as_str()
                        .unwrap()
                        .contains(&format!("hook {action} --harness grok")));
                } else {
                    let suffix = if event == "PreToolUse" {
                        " || exit 2"
                    } else {
                        ""
                    };
                    assert_eq!(
                        entry["command"],
                        format!("sanctum hook {action} --harness grok{suffix}")
                    );
                }
            }
        }
    }

    #[test]
    fn grok_windows_wrapper_keeps_executable_outside_its_script() {
        let executable = r"C:\Program Files\Sanctum's build\sanctum.exe";
        let handler = &grok_windows_pre_handler("pre-read", executable)[0];
        assert_eq!(handler["env"]["SANCTUM_HOOK_BINARY"], executable);
        assert!(handler["command"]
            .as_str()
            .unwrap()
            .ends_with("powershell.exe"));
        let script = handler["args"][4].as_str().unwrap();
        assert!(script.contains("& $env:SANCTUM_HOOK_BINARY hook pre-read --harness grok"));
        assert!(script.contains("exit 2"));
        assert!(!script.contains(executable));
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn grok_missing_pre_tool_executable_returns_explicit_denial() {
        let temp = tempfile::tempdir().unwrap();
        let handler = &grok_handler("pre-read")[0];
        #[cfg(unix)]
        let mut command = {
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", handler["command"].as_str().unwrap()]);
            cmd
        };
        #[cfg(windows)]
        let mut command = {
            let mut cmd = std::process::Command::new(handler["command"].as_str().unwrap());
            cmd.args(
                handler["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap()),
            );
            cmd.env(
                "SANCTUM_HOOK_BINARY",
                temp.path().join("missing executable.exe"),
            );
            cmd
        };
        let output = command
            .current_dir(temp.path())
            .env("PATH", temp.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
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
        assert!(matchers
            .iter()
            .any(|m| m.split('|').any(|name| name == "write")));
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
            ("postToolUse", "post-mcp --harness cursor"),
        ] {
            let entries = hooks["hooks"][event].as_array().expect("event array");
            assert_eq!(entries[0]["command"], format!("sanctum hook {action}"));
        }
        // Cursor has no before-edit event; writes are gated via preToolUse.
        let pre_tool = hooks["hooks"]["preToolUse"]
            .as_array()
            .expect("preToolUse array");
        assert_eq!(
            pre_tool[0]["matcher"],
            "Write|Edit|StrReplace|MultiEdit|Delete|EditNotebook"
        );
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
    fn windsurf_hooks_declare_every_handler() {
        let hooks = build_windsurf_hooks();
        for (event, action) in [
            ("pre_run_command", "pre-bash"),
            ("post_run_command", "post-bash"),
            ("pre_read_code", "pre-read"),
            ("pre_write_code", "pre-write"),
            ("pre_mcp_tool_use", "pre-mcp"),
            ("post_mcp_tool_use", "post-mcp"),
        ] {
            let entries = hooks["hooks"][event].as_array().expect("event array");
            assert_eq!(entries[0]["command"], format!("sanctum hook {action}"));
        }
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

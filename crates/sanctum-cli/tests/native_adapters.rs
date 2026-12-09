//! Run the installed adapter files with host-shaped lifecycle events and the real CLI.
#![allow(clippy::expect_used, clippy::unwrap_used)]
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn install(home: &Path, operation: &str, tool: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sanctum"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .current_dir(home)
        .args(["hooks", operation, tool])
        .output()
        .expect("run sanctum hooks")
}

fn have_node() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn opencode_v2_tool_lifecycle_and_safe_removal() {
    if !have_node() {
        return;
    }
    let dir = tempfile::tempdir().expect("temporary home");
    let home = dir.path();
    assert!(install(home, "install", "opencode").status.success());
    assert!(install(home, "install", "opencode").status.success());
    let plugin = home.join(".config/opencode/plugins/sanctum.js");
    let package = home.join(".config/opencode/node_modules/@opencode/plugin");
    fs::create_dir_all(&package).expect("create SDK fixture");
    fs::write(
        home.join(".config/opencode/package.json"),
        r#"{"type":"module"}"#,
    )
    .expect("module");
    fs::write(
        package.join("package.json"),
        r#"{"type":"module","exports":"./index.js"}"#,
    )
    .expect("exports");
    fs::write(
        package.join("index.js"),
        "export const Plugin = {define: options => options};",
    )
    .expect("SDK registration");
    let fixture = r"
        import assert from 'node:assert/strict';
        import {pathToFileURL} from 'node:url';
        const {default: plugin} = await import(pathToFileURL(process.argv[1]));
        const hooks = {};
        await plugin.setup({session: {get: async ({sessionID}) => { assert.equal(sessionID, 'local'); return {location:{directory:process.cwd()}}; }}, tool: {
            hook: async (name, callback) => hooks[name] = callback
        }});
        await hooks['execute.before']({sessionID:'local',tool:'read',input:{path:'README.md'}});
        await assert.rejects(() => hooks['execute.before']({sessionID:'local',tool:'read',input:{path:'.env'}}));
        await hooks['execute.after']({sessionID:'local',tool:'shell',status:'completed',input:{command:'pwd'},result:{output:'ok'}});
    ";
    let check = Command::new("node")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .current_dir(home)
        .args(["--input-type=module", "-e", fixture])
        .arg(&plugin)
        .output()
        .expect("run callbacks");
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let original = fs::read(&plugin).expect("plugin");
    fs::write(
        &plugin,
        [original.as_slice(), b"// manual customization\n"].concat(),
    )
    .expect("edit");
    assert!(!install(home, "remove", "opencode").status.success());
    assert!(plugin.exists());
    fs::write(&plugin, original).expect("restore original");
    assert!(install(home, "remove", "opencode").status.success());
    assert!(!plugin.exists());
}

#[cfg(unix)]
#[test]
fn cline_extension_cancels_denied_grouped_reads() {
    use std::io::Write;
    use std::process::Stdio;
    if !have_node() {
        return;
    }
    let dir = tempfile::tempdir().expect("temporary home");
    let home = dir.path();
    let hooks = home.join("Documents/Cline/Hooks");
    fs::create_dir_all(&hooks).expect("hooks");
    fs::write(hooks.join("PostToolUse"), "user script").expect("unrelated hook");
    assert!(!install(home, "install", "cline").status.success());
    assert!(!hooks.join("PreToolUse").exists());
    assert_eq!(
        fs::read_to_string(hooks.join("PostToolUse")).unwrap(),
        "user script"
    );
    fs::remove_file(hooks.join("PostToolUse")).expect("remove fixture");
    assert!(install(home, "install", "cline").status.success());
    for (event, payload, cancel) in [
        (
            "PreToolUse",
            r#"{"preToolUse":{"toolName":"read_files","parameters":{"files":"[{\"path\":\"README.md\"}]"}}}"#,
            false,
        ),
        (
            "PreToolUse",
            r#"{"preToolUse":{"toolName":"read_files","parameters":{"files":"[{\"path\":\"README.md\"},{\"path\":\".env\"}]"}}}"#,
            true,
        ),
        ("PreToolUse", "{}", true),
        (
            "PostToolUse",
            r#"{"postToolUse":{"toolName":"execute_command","parameters":{"command":"pwd"},"result":"ok"}}"#,
            false,
        ),
    ] {
        let mut child = Command::new(hooks.join(event))
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("APPDATA", home.join("AppData/Roaming"))
            .env("LOCALAPPDATA", home.join("AppData/Local"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .current_dir(home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("invoke adapter");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .expect("send event");
        let output = child.wait_with_output().expect("adapter completion");
        assert!(output.status.success());
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["cancel"], cancel, "{response}");
    }
    assert!(install(home, "remove", "cline").status.success());
}

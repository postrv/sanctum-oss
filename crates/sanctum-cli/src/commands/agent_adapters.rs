//! Native `OpenCode` v2 server plugin and Cline VS Code file hooks.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use sanctum_types::errors::CliError;
use sha2::{Digest, Sha256};

const OPENCODE_HEADER: &str = "// Managed by Sanctum: OpenCode v2 server plugin\n";
const CLINE_HEADER: &str = "#!/bin/sh\n# Managed by Sanctum: Cline VS Code hook\n";
const CHECK: &str = include_str!("adapters/check.js");
const OPENCODE: &str = include_str!("adapters/opencode.js");
const CLINE: &str = include_str!("adapters/cline.js");

fn home() -> Result<PathBuf, CliError> {
    super::user_home_dir()
        .ok_or_else(|| CliError::CommandFailed("home directory unavailable".into()))
}

fn opencode_path() -> Result<PathBuf, CliError> {
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or(home()?.join(".config"));
    Ok(root.join("opencode/plugins/sanctum.js"))
}

fn cline_dir() -> Result<PathBuf, CliError> {
    Ok(home()?.join("Documents/Cline/Hooks"))
}

fn adapter_check() -> Result<String, CliError> {
    let exe = std::env::current_exe()?;
    let exe = exe
        .to_str()
        .ok_or_else(|| CliError::InvalidArgs("adapter executable path must be UTF-8".into()))?;
    Ok(CHECK.replace(
        "__SANCTUM_EXECUTABLE__",
        &serde_json::Value::String(exe.to_owned()).to_string(),
    ))
}

fn footer(header: &str) -> &'static str {
    if header == CLINE_HEADER {
        "# sanctum-sha256 "
    } else {
        "// sanctum-sha256 "
    }
}

fn sealed(text: &str, header: &str) -> String {
    format!(
        "{text}{}{:x}\n",
        footer(header),
        Sha256::digest(text.as_bytes())
    )
}

fn installed(path: &Path, header: &str) -> bool {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file()) {
        return false;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let Some((body, digest)) = text.rsplit_once(footer(header)) else {
        return false;
    };
    body.starts_with(header)
        && digest.trim_end() == format!("{:x}", Sha256::digest(body.as_bytes()))
}

fn install(path: &Path, content: &str, header: &str) -> Result<bool, CliError> {
    let content = sealed(content, header);
    let exists = match fs::symlink_metadata(path) {
        Ok(_) if installed(path, header) => true,
        Ok(_) => {
            return Err(CliError::CommandFailed(format!(
                "preserved existing {}. Move it aside or merge its hook before installing Sanctum.",
                path.display()
            )))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let parent = path
        .parent()
        .ok_or_else(|| CliError::InvalidArgs("adapter has no parent directory".into()))?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(content.as_bytes())?;
    #[cfg(unix)]
    if header == CLINE_HEADER {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    file.as_file().sync_all()?;
    if exists {
        file.persist(path).map_err(|err| err.error)?;
    } else {
        file.persist_noclobber(path).map_err(|err| err.error)?;
    }
    Ok(!exists)
}

fn remove(path: &Path, header: &str) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    if !installed(path, header) {
        return Err(CliError::CommandFailed(format!(
            "preserved a non-Sanctum hook at {}",
            path.display()
        )));
    }
    fs::remove_file(path)?;
    Ok(())
}

pub(super) fn install_opencode() -> Result<(), CliError> {
    let path = opencode_path()?;
    install(
        &path,
        &format!("{OPENCODE_HEADER}{}\n{OPENCODE}", adapter_check()?),
        OPENCODE_HEADER,
    )?;
    #[allow(clippy::print_stdout)]
    {
        println!(
            "Installed the OpenCode v2 server plugin at {}. Reload the OpenCode server.",
            path.display()
        );
    }
    Ok(())
}

pub(super) fn remove_opencode() -> Result<(), CliError> {
    remove(&opencode_path()?, OPENCODE_HEADER)
}

pub(super) fn opencode_installed() -> bool {
    opencode_path().is_ok_and(|p| installed(&p, OPENCODE_HEADER))
}

fn cline_script(node: &Path, event: &str, post: bool, check: &str) -> Result<String, CliError> {
    let node = node
        .to_str()
        .ok_or_else(|| CliError::InvalidArgs("Node path must be UTF-8".into()))?;
    let js = format!("{check}\n{CLINE}")
        .replace("__CLINE_EVENT__", &format!("\"{event}\""))
        .replace("__CLINE_POST__", if post { "true" } else { "false" });
    let quote = |s: &str| {
        shlex::try_quote(s)
            .map(std::borrow::Cow::into_owned)
            .map_err(|e| CliError::InvalidArgs(e.to_string()))
    };
    Ok(format!("{CLINE_HEADER}unset NODE_OPTIONS NODE_PATH\n{} --input-type=module -e {} || printf '%s\\n' '{{\"cancel\":true,\"errorMessage\":\"Sanctum hook runtime unavailable\"}}'\n", quote(node)?, quote(&js)?))
}

pub(super) fn install_cline() -> Result<(), CliError> {
    if !cfg!(unix) {
        return Err(CliError::CommandFailed("Cline VS Code uses PowerShell hooks on Windows. The Sanctum Cline adapter currently requires a Unix extension host.".into()));
    }
    let dir = cline_dir()?;
    let node = super::find_in_path("node").ok_or_else(|| {
        CliError::CommandFailed(
            "install Node.js on the Cline extension host before installing Sanctum's Cline hooks"
                .into(),
        )
    })?;
    let check = adapter_check()?;
    let pre = dir.join("PreToolUse");
    let post = dir.join("PostToolUse");
    let pre_content = cline_script(&node, "preToolUse", false, &check)?;
    let post_content = cline_script(&node, "postToolUse", true, &check)?;
    let created_pre = install(&pre, &pre_content, CLINE_HEADER)?;
    if let Err(e) = install(&post, &post_content, CLINE_HEADER) {
        if created_pre {
            let _ = remove(&pre, CLINE_HEADER);
        }
        return Err(e);
    }
    #[allow(clippy::print_stdout)]
    {
        println!(
            "Installed Cline VS Code hook files in {}. Enable Hooks in Cline's feature settings.",
            dir.display()
        );
    }
    Ok(())
}

pub(super) fn remove_cline() -> Result<(), CliError> {
    let dir = cline_dir()?;
    remove(&dir.join("PreToolUse"), CLINE_HEADER)?;
    remove(&dir.join("PostToolUse"), CLINE_HEADER)
}

pub(super) fn cline_installed() -> bool {
    cline_dir().is_ok_and(|dir| {
        ["PreToolUse", "PostToolUse"].iter().all(|name| {
            let path = dir.join(name);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if !path
                    .metadata()
                    .is_ok_and(|m| m.permissions().mode() & 0o100 != 0)
                {
                    return false;
                }
            }
            cfg!(unix) && installed(&path, CLINE_HEADER)
        })
    })
}

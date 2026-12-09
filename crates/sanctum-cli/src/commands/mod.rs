mod agent_adapters;
pub mod allow;
pub mod audit;
pub mod budget;
pub mod config;
pub mod daemon;
pub mod doctor;
pub mod dummy;
pub mod entropy;
pub mod fix;
pub mod hook;
pub mod hooks;
pub mod init;
pub mod policy;
pub mod proxy;
pub mod review;
pub mod run;
pub mod scan;
pub mod status;

use std::io::IsTerminal;
use std::path::PathBuf;

/// Cross-platform user home directory (`HOME` on Unix, `USERPROFILE` on Windows).
#[must_use]
pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Cross-platform executable lookup on `PATH` (no Unix `which` dependency).
#[must_use]
pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let cwd = std::env::current_dir().ok()?.canonicalize().ok()?;
    let workspace = cwd
        .ancestors()
        .find(|p| p.join(".git").exists())
        .unwrap_or(&cwd);
    for dir in std::env::split_paths(&path_var).filter(|d| d.is_absolute()) {
        let candidate = dir.join(binary);
        if let Some(path) = host_executable(&candidate, workspace) {
            return Some(path);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{binary}.{ext}"));
                if let Some(path) = host_executable(&with_ext, workspace) {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// Locate the daemon shipped alongside this CLI, or a host-installed binary.
fn daemon_binary() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.parent()
                .map(|d| d.join(format!("sanctum-daemon{}", std::env::consts::EXE_SUFFIX)))
        })
        .filter(|p| p.is_file())
        .or_else(|| find_in_path("sanctum-daemon"))
}

/// Only select an executable outside the project whose policy is being enforced.
fn host_executable(path: &std::path::Path, workspace: &std::path::Path) -> Option<PathBuf> {
    let path = path.canonicalize().ok()?;
    let meta = path.metadata().ok()?;
    if !meta.is_file() || path.starts_with(workspace) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    Some(path)
}

/// Return `true` if colored output should be used.
///
/// Respects the `NO_COLOR` environment variable (<https://no-color.org/>)
/// and checks whether stderr is attached to a terminal.
pub fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal()
}

/// Return a coloured (or plain) level label for human-readable output.
pub fn colorize_level(level: &str) -> String {
    if use_color() {
        match level {
            "Critical" => "\x1b[31m[CRITICAL]\x1b[0m".to_string(),
            "Warning" => "\x1b[33m[WARNING]\x1b[0m".to_string(),
            "Info" => "\x1b[34m[INFO]\x1b[0m".to_string(),
            other => format!("[{other}]"),
        }
    } else {
        match level {
            "Critical" => "[CRITICAL]".to_string(),
            "Warning" => "[WARNING]".to_string(),
            "Info" => "[INFO]".to_string(),
            other => format!("[{other}]"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn colorize_level_no_ansi_when_color_disabled() {
        // Force NO_COLOR to disable color
        std::env::set_var("NO_COLOR", "1");
        let critical = colorize_level("Critical");
        let warning = colorize_level("Warning");
        let info = colorize_level("Info");
        let other = colorize_level("Debug");
        std::env::remove_var("NO_COLOR");

        // Verify no ANSI escape sequences
        assert!(
            !critical.contains("\x1b["),
            "Critical should have no ANSI escapes"
        );
        assert!(
            !warning.contains("\x1b["),
            "Warning should have no ANSI escapes"
        );
        assert!(!info.contains("\x1b["), "Info should have no ANSI escapes");
        assert!(
            !other.contains("\x1b["),
            "Other should have no ANSI escapes"
        );

        // Verify text content
        assert_eq!(critical, "[CRITICAL]");
        assert_eq!(warning, "[WARNING]");
        assert_eq!(info, "[INFO]");
        assert_eq!(other, "[Debug]");
    }
}

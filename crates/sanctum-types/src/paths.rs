//! Well-known filesystem paths used by Sanctum.
//!
//! Follows XDG Base Directory Specification on Linux and standard
//! `~/Library` conventions on macOS.

use std::path::PathBuf;

use crate::ipc_transport::IpcEndpoint;

/// Name of the dot directory that holds a Sanctum config, both in a project
/// (`<repo>/.sanctum/`) and in the user's home (`~/.sanctum/`).
pub const DOT_CONFIG_DIR_NAME: &str = ".sanctum";

/// Name of the config file inside a config directory.
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Well-known paths for credential files and Sanctum data.
#[derive(Debug, Clone)]
pub struct WellKnownPaths {
    /// SSH directory (~/.ssh).
    pub ssh_dir: PathBuf,
    /// Sanctum data directory (`XDG_DATA_HOME/sanctum` or ~/Library/Application Support/sanctum).
    pub data_dir: PathBuf,
    /// Sanctum configuration directory (`XDG_CONFIG_HOME/sanctum` or ~/Library/Application Support/sanctum).
    pub config_dir: PathBuf,
    /// Quarantine directory within the data dir.
    pub quarantine_dir: PathBuf,
    /// Audit log directory within the data dir.
    pub log_dir: PathBuf,
    /// PID file location.
    pub pid_file: PathBuf,
    /// IPC socket location.
    pub socket_path: PathBuf,
}

impl WellKnownPaths {
    /// Construct paths for the current platform, returning an error when `HOME`
    /// is not set.
    ///
    /// # Errors
    ///
    /// Returns `Err` if `detect()` returns `None` (i.e. the `HOME` environment
    /// variable is missing).
    pub fn require() -> Result<Self, String> {
        Self::detect()
            .ok_or_else(|| "HOME environment variable not set — cannot determine safe paths".into())
    }

    /// Construct paths for the current platform, respecting XDG on Linux.
    ///
    /// # Errors
    ///
    /// Returns `None` if the home directory cannot be determined.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let home = home_dir()?;
        let ssh_dir = home.join(".ssh");

        let (data_dir, config_dir) = platform_dirs(&home);

        let quarantine_dir = data_dir.join("quarantine");
        let log_dir = data_dir.join("logs");
        let pid_file = data_dir.join("sanctum.pid");
        let socket_path = data_dir.join("sanctum.sock");

        Some(Self {
            ssh_dir,
            data_dir,
            config_dir,
            quarantine_dir,
            log_dir,
            pid_file,
            socket_path,
        })
    }

    /// Path of the user's global config file.
    ///
    /// `~/.sanctum/config.toml` wins when it exists, and the platform config
    /// directory is used otherwise. Both locations are in the wild: `sanctum
    /// status`, `sanctum doctor`, and every published example point at the dot
    /// directory, while the platform directory is what [`Self::detect`]
    /// computes. Resolving that split in one place is what stops a user's
    /// global config from being written in one location and read from another —
    /// a silent failure in which every MCP allowlist entry the user wrote is
    /// simply never seen, and every tool it named is denied.
    #[must_use]
    pub fn global_config_path(&self) -> PathBuf {
        if let Some(dot_config) = home_dir().map(|home| home.join(DOT_CONFIG_DIR_NAME)) {
            let candidate = dot_config.join(CONFIG_FILE_NAME);
            if !matches!(std::fs::symlink_metadata(&candidate), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                return candidate;
            }
        }
        self.config_dir.join(CONFIG_FILE_NAME)
    }

    /// Return the platform IPC endpoint.
    #[must_use]
    pub fn ipc_endpoint(&self) -> IpcEndpoint {
        IpcEndpoint::platform_default(&self.socket_path)
    }
}

impl Default for WellKnownPaths {
    fn default() -> Self {
        Self::detect().unwrap_or_else(|| {
            tracing::warn!(
                "HOME not set — falling back to user-specific /tmp directory with restricted permissions"
            );

            // Use a user-specific fallback to prevent symlink attacks on shared /tmp.
            // We use the real UID (not PID) so that the directory is stable across
            // process restarts and cannot be recycled by another user.
            #[cfg(unix)]
            let uid = nix::unistd::geteuid().as_raw();
            #[cfg(unix)]
            let fallback = PathBuf::from(format!("/tmp/sanctum-{uid}"));
            #[cfg(windows)]
            let fallback = std::env::var_os("TEMP")
                .map_or_else(|| PathBuf::from(r"C:\Windows\Temp"), PathBuf::from)
                .join(format!(
                    "sanctum-{}",
                    current_username().unwrap_or_else(|| std::process::id().to_string())
                ));
            #[cfg(not(any(unix, windows)))]
            let fallback = PathBuf::from(format!("/tmp/sanctum-{}", std::process::id()));

            // Create and verify the fallback directory safely (reject symlinks / wrong owner).
            let safe_fallback = if crate::fs_safety::ensure_secure_dir(&fallback).is_ok() {
                fallback
            } else {
                let unique = PathBuf::from(format!(
                    "/tmp/sanctum-fallback-{}",
                    std::process::id()
                ));
                #[allow(clippy::let_underscore_must_use)]
                let _ = crate::fs_safety::ensure_secure_dir(&unique);
                unique
            };

            Self {
                ssh_dir: safe_fallback.join(".ssh"),
                data_dir: safe_fallback.clone(),
                config_dir: safe_fallback.clone(),
                quarantine_dir: safe_fallback.join("quarantine"),
                log_dir: safe_fallback.join("logs"),
                pid_file: safe_fallback.join("sanctum.pid"),
                socket_path: safe_fallback.join("sanctum.sock"),
            }
        })
    }
}

/// Credential file paths that Sanctum monitors for unexpected access.
#[must_use]
pub fn credential_paths() -> Vec<PathBuf> {
    let Some(home) = home_dir() else {
        return Vec::new();
    };

    #[allow(unused_mut)]
    let mut paths = vec![
        home.join(".ssh"),
        home.join(".gnupg"),
        home.join(".aws/credentials"),
        home.join(".aws/config"),
        home.join(".config/gcloud"),
        home.join(".config/gh/hosts.yml"),
        home.join(".azure"),
        home.join(".npmrc"),
        home.join(".pypirc"),
        home.join(".netrc"),
        home.join(".git-credentials"),
        home.join(".docker/config.json"),
        home.join(".kube/config"),
        home.join(".cargo/credentials.toml"),
        home.join(".claude/.credentials.json"),
    ];

    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            paths.push(appdata.join("NuGet/NuGet.Config"));
            paths.push(appdata.join("GitHub CLI/hosts.yml"));
        }
        if let Some(localappdata) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            paths.push(localappdata.join("NuGet/Cache"));
            paths.push(localappdata.join("Docker/config.json"));
        }
        paths.push(home.join(".nuget/NuGet/NuGet.Config"));
        paths.push(home.join(".azure"));
        paths.push(home.join(".git-credentials"));
        paths.push(home.join(".kube/config"));
        paths.push(home.join("AppData/Roaming/gcloud"));
    }

    let mut seen = std::collections::HashSet::new();
    paths.retain(|path| seen.insert(path.clone()));
    paths
}

/// Resolve the home directory.
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Platform-specific data and config directories.
fn platform_dirs(home: &std::path::Path) -> (PathBuf, PathBuf) {
    #[cfg(target_os = "macos")]
    {
        let base = home.join("Library/Application Support/sanctum");
        (base.clone(), base)
    }

    #[cfg(target_os = "linux")]
    {
        let data = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".local/share"))
            .join("sanctum");

        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".config"))
            .join("sanctum");

        (data, config)
    }

    #[cfg(target_os = "windows")]
    {
        let data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map_or_else(|| home.join("AppData").join("Local"), PathBuf::from)
            .join("sanctum");

        let config = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map_or_else(|| home.join("AppData").join("Roaming"), PathBuf::from)
            .join("sanctum");

        (data, config)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let base = home.join(".sanctum");
        (base.clone(), base)
    }
}

#[cfg(windows)]
fn current_username() -> Option<String> {
    crate::windows_security::current_username_for_endpoint()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    /// Run `require()` without HOME set in a child process so we don't
    /// poison the environment for concurrent tests.
    #[test]
    fn require_returns_err_when_home_unset() {
        let exe = std::env::current_exe().expect("current_exe should be available");
        let output = std::process::Command::new(exe)
            .env_remove("HOME")
            .env_remove("USERPROFILE")
            .args([
                "--ignored",
                "--exact",
                "paths::tests::require_returns_err_when_home_unset_inner",
                "--nocapture",
            ])
            .output()
            .expect("failed to spawn subprocess");
        assert!(
            output.status.success(),
            "subprocess failed:\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// Inner test executed only via the subprocess spawned above.
    /// The parent test unsets HOME before spawning this. If HOME is present
    /// (e.g. when run directly via `--ignored`), the test skips itself.
    #[test]
    #[ignore = "executed only via subprocess from require_returns_err_when_home_unset"]
    fn require_returns_err_when_home_unset_inner() {
        if home_dir().is_some() {
            // Running directly (not via the subprocess wrapper) — skip.
            return;
        }
        let result = WellKnownPaths::require();
        assert!(result.is_err(), "require() should fail without HOME");
        let msg = result.expect_err("already checked is_err");
        assert!(
            msg.contains("HOME environment variable not set"),
            "unexpected error message: {msg}"
        );
    }

    #[test]
    fn global_config_path_prefers_the_dot_directory_when_present() {
        let paths = WellKnownPaths::default();
        let resolved = paths.global_config_path();
        assert!(resolved.ends_with(CONFIG_FILE_NAME));

        let dot_config = home_dir()
            .expect("HOME should be set in test")
            .join(DOT_CONFIG_DIR_NAME)
            .join(CONFIG_FILE_NAME);
        if dot_config.exists() {
            assert_eq!(
                resolved, dot_config,
                "an existing ~/.sanctum/config.toml must be the one that is read"
            );
        } else {
            assert_eq!(resolved, paths.config_dir.join(CONFIG_FILE_NAME));
        }
    }

    #[test]
    fn well_known_paths_are_platform_appropriate() {
        let paths = WellKnownPaths::default();
        assert!(paths.ssh_dir.ends_with(".ssh"));

        #[cfg(target_os = "linux")]
        assert!(
            paths
                .data_dir
                .to_string_lossy()
                .contains(".local/share/sanctum")
                || paths.data_dir.to_string_lossy().contains("sanctum")
        );

        #[cfg(target_os = "macos")]
        assert!(paths
            .data_dir
            .to_string_lossy()
            .contains("Library/Application Support/sanctum"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_xdg_var_uses_default() {
        // When XDG_DATA_HOME is set to "" the code should fall back to the
        // default (~/.local/share) rather than producing a relative path.
        let home = std::env::var("HOME").expect("HOME should be set in test");
        std::env::set_var("XDG_DATA_HOME", "");
        std::env::set_var("XDG_CONFIG_HOME", "");
        let paths = WellKnownPaths::detect().expect("detect should succeed with HOME set");
        std::env::remove_var("XDG_DATA_HOME");
        std::env::remove_var("XDG_CONFIG_HOME");
        assert!(
            paths.data_dir.is_absolute(),
            "data_dir should be absolute, got: {}",
            paths.data_dir.display()
        );
        assert!(
            paths.config_dir.is_absolute(),
            "config_dir should be absolute, got: {}",
            paths.config_dir.display()
        );
        let expected_data = std::path::Path::new(&home).join(".local/share/sanctum");
        assert_eq!(paths.data_dir, expected_data);
    }

    #[test]
    fn credential_paths_are_not_empty() {
        // Should find paths if HOME is set (which it should be in test environments)
        if std::env::var_os("HOME").is_some() {
            let paths = credential_paths();
            assert!(!paths.is_empty());
        }
    }

    #[test]
    fn credential_paths_do_not_contain_duplicates() {
        let paths = credential_paths();
        let unique: std::collections::HashSet<_> = paths.iter().collect();
        assert_eq!(unique.len(), paths.len());
    }

    #[test]
    fn ipc_endpoint_is_platform_appropriate() {
        let paths = WellKnownPaths::default();
        #[cfg(windows)]
        assert!(matches!(paths.ipc_endpoint(), IpcEndpoint::NamedPipe(_)));
        #[cfg(not(windows))]
        assert!(matches!(paths.ipc_endpoint(), IpcEndpoint::Unix(_)));
    }

    #[test]
    fn ipc_endpoint_matches_transport_default() {
        let paths = WellKnownPaths::default();
        let endpoint = paths.ipc_endpoint();
        assert_eq!(endpoint, IpcEndpoint::platform_default(&paths.socket_path));
    }
}

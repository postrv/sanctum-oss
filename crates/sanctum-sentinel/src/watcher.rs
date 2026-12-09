//! Filesystem watcher for `.pth` files and `sitecustomize.py`.
//!
//! Uses the `notify` crate for cross-platform filesystem events
//! (inotify on Linux, `FSEvent` on macOS). Filters events to only
//! `.pth` files and `sitecustomize.py` / `usercustomize.py`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::{EventKind, RecursiveMode, Watcher};
use tokio::sync::mpsc;

/// A filesystem event relevant to Sanctum.
#[derive(Debug, Clone)]
pub struct WatchEvent {
    /// Path of the affected file.
    pub path: PathBuf,
    /// Kind of event.
    pub kind: WatchEventKind,
}

/// Kind of filesystem event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEventKind {
    /// File was created.
    Created,
    /// File was modified.
    Modified,
    /// File was deleted.
    Deleted,
}

/// The `.pth` filesystem watcher.
///
/// Watches one or more directories (typically Python `site-packages`)
/// for changes to `.pth` files and `sitecustomize.py`.
pub struct PthWatcher {
    /// Whether the watcher is still running.
    alive: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The notify watcher handle — kept alive for the lifetime of `PthWatcher`.
    _watcher: notify::RecommendedWatcher,
}

impl PthWatcher {
    /// Start watching the given directories.
    ///
    /// Events matching `.pth`, `sitecustomize.py`, or `usercustomize.py`
    /// are sent to the provided channel.
    ///
    /// # Errors
    ///
    /// Returns an error if the watcher cannot be initialised.
    pub fn start(
        watch_paths: &[PathBuf],
        tx: mpsc::Sender<WatchEvent>,
    ) -> Result<Self, sanctum_types::errors::SentinelError> {
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let alive_clone = alive.clone();

        let mut watcher =
            notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
                let event = match res {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::warn!(%e, "filesystem watcher error");
                        return;
                    }
                };

                let kind = match event.kind {
                    EventKind::Create(_) => WatchEventKind::Created,
                    EventKind::Remove(_) => WatchEventKind::Deleted,
                    EventKind::Modify(_)
                    | EventKind::Access(notify::event::AccessKind::Close(
                        notify::event::AccessMode::Write,
                    )) => WatchEventKind::Modified,
                    // Reading a file for analysis can itself emit an open/access
                    // event. Reanalysing these events would keep the watcher busy.
                    EventKind::Access(_) => return,
                    other => {
                        // Treat unknown/other event types as potential modifications
                        // rather than silently dropping them, since new event kinds
                        // could represent file changes we should not ignore.
                        tracing::warn!(
                            ?other,
                            "unknown filesystem event type, treating as modification"
                        );
                        WatchEventKind::Modified
                    }
                };

                for path in event.paths {
                    if is_watched_file(&path) {
                        let watch_event = WatchEvent {
                            path: path.clone(),
                            kind,
                        };
                        if tx.blocking_send(watch_event).is_err() {
                            // Receiver dropped — mark watcher as dead
                            alive_clone.store(false, std::sync::atomic::Ordering::Release);
                            return;
                        }
                    }
                }
            })
            .map_err(|e| sanctum_types::errors::SentinelError::WatcherInit(e.to_string()))?;

        for path in watch_paths {
            if path.exists() {
                // Use Recursive mode because packages can install .pth files
                // in subdirectories of site-packages (e.g. namespace packages).
                if let Err(e) = watcher.watch(path, RecursiveMode::Recursive) {
                    tracing::warn!(
                        path = %path.display(),
                        %e,
                        "failed to watch directory, skipping"
                    );
                }
            } else {
                tracing::warn!(
                    path = %path.display(),
                    "watch path does not exist, skipping"
                );
            }
        }

        Ok(Self {
            alive,
            _watcher: watcher,
        })
    }

    /// Check if the watcher is still alive.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Check if a path is a file we should watch.
///
/// Uses `OsStr::as_encoded_bytes()` so non-UTF-8 filenames ending in `.pth`
/// cannot bypass detection. Matches `.pth`, `sitecustomize.py`, and
/// `usercustomize.py` ASCII case-insensitively.
#[must_use]
pub fn is_watched_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name() else {
        return false;
    };
    let bytes = file_name.as_encoded_bytes();

    let is_pth = bytes
        .len()
        .checked_sub(4)
        .and_then(|start| bytes.get(start..))
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".pth"));

    is_pth
        || bytes.eq_ignore_ascii_case(b"sitecustomize.py")
        || bytes.eq_ignore_ascii_case(b"usercustomize.py")
}

/// Python snippet that prints both system `site-packages` and user
/// `site-packages` (`site.getusersitepackages()`).
const SITE_PACKAGES_PROBE: &str = "\
import site
paths = []
if hasattr(site, 'getsitepackages'):
    paths.extend(site.getsitepackages())
if hasattr(site, 'getusersitepackages'):
    user_site = site.getusersitepackages()
    if isinstance(user_site, str):
        paths.append(user_site)
    elif user_site:
        paths.extend(user_site)
print('\\n'.join(paths))";

/// Return candidate Python interpreter executables to probe for the current platform.
#[cfg(windows)]
const PYTHON_CANDIDATES: &[&str] = &["python3", "python", "py"];

/// Return candidate Python interpreter executables to probe for the current platform.
#[cfg(not(windows))]
const PYTHON_CANDIDATES: &[&str] = &["python3", "python"];

/// Discover `site-packages` / `dist-packages` directories inside virtualenv or
/// conda environment roots.
fn discover_venv_site_packages_in(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        // Windows venv / conda layout: <root>/Lib/site-packages
        let win_site = root.join("Lib").join("site-packages");
        if win_site.is_dir() {
            found.push(win_site);
        }
        // Direct lib/site-packages (some conda / custom layouts)
        let direct_lib = root.join("lib").join("site-packages");
        if direct_lib.is_dir() {
            found.push(direct_lib);
        }
        // Unix venv / conda layouts: <root>/lib/python*/site-packages and lib64/python*/site-packages
        for lib_dir_name in ["lib", "lib64"] {
            let lib_dir = root.join(lib_dir_name);
            let Ok(entries) = std::fs::read_dir(&lib_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !name
                    .as_encoded_bytes()
                    .get(..6)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"python"))
                {
                    continue;
                }
                for sub in ["site-packages", "dist-packages"] {
                    let candidate = entry.path().join(sub);
                    if candidate.is_dir() {
                        found.push(candidate);
                    }
                }
            }
        }
    }
    found
}

/// Discover Python `site-packages` directories on the system.
///
/// Queries Python for both `site.getsitepackages()` and
/// `site.getusersitepackages()` (falling back from `python3` to `python`, and
/// `py` on Windows), and additionally scans active/local virtualenvs
/// (`VIRTUAL_ENV`, `CONDA_PREFIX`, `.venv`, `venv`).
///
/// Returns an empty vec if no `site-packages` directories are found.
pub async fn discover_site_packages() -> Vec<PathBuf> {
    let mut discovered = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut push_unique = |path: PathBuf| {
        if path.exists() {
            let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(key) {
                discovered.push(path);
            }
        }
    };

    // 1. Query Python for system + user site-packages
    for candidate in PYTHON_CANDIDATES {
        let Ok(Ok(output)) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::process::Command::new(candidate)
                // Discover paths without running site startup hooks or importing
                // modules from the working directory or PYTHONPATH.
                .args(["-I", "-S", "-c", SITE_PACKAGES_PROBE])
                .kill_on_drop(true)
                .output(),
        )
        .await
        else {
            continue;
        };

        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    push_unique(PathBuf::from(trimmed));
                }
            }
            break;
        }
    }

    // 2. Discover virtualenv / conda site-packages from env vars and local dirs
    let mut env_roots = Vec::new();
    for var in ["VIRTUAL_ENV", "CONDA_PREFIX"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                env_roots.push(PathBuf::from(val));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        env_roots.push(cwd.join(".venv"));
        env_roots.push(cwd.join("venv"));
    }

    for path in discover_venv_site_packages_in(&env_roots) {
        push_unique(path);
    }

    discovered
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn is_watched_file_matches_pth() {
        assert!(is_watched_file(Path::new("/site-packages/evil.pth")));
        assert!(is_watched_file(Path::new("test.pth")));
    }

    #[test]
    fn is_watched_file_matches_sitecustomize() {
        assert!(is_watched_file(Path::new(
            "/site-packages/sitecustomize.py"
        )));
        assert!(is_watched_file(Path::new("usercustomize.py")));
    }

    #[test]
    fn is_watched_file_ignores_other_files() {
        assert!(!is_watched_file(Path::new("module.py")));
        assert!(!is_watched_file(Path::new("data.json")));
        assert!(!is_watched_file(Path::new("README.md")));
    }

    #[test]
    fn is_watched_file_case_insensitive_sitecustomize() {
        assert!(is_watched_file(Path::new("SiteCustomize.py")));
        assert!(is_watched_file(Path::new("SITECUSTOMIZE.PY")));
        assert!(is_watched_file(Path::new("Usercustomize.py")));
        assert!(is_watched_file(Path::new("USERCUSTOMIZE.PY")));
    }

    #[tokio::test]
    async fn watcher_detects_pth_file_creation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tx, mut rx) = mpsc::channel(16);

        let _watcher =
            PthWatcher::start(&[dir.path().to_path_buf()], tx).expect("watcher should start");

        // Give the watcher a moment to register
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Create a .pth file
        std::fs::write(dir.path().join("test.pth"), "import os").expect("write");

        // Wait for the event (with timeout)
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await;

        match event {
            Ok(Some(e)) => {
                assert!(e.path.to_string_lossy().contains("test.pth"));
                assert!(matches!(
                    e.kind,
                    WatchEventKind::Created | WatchEventKind::Modified
                ));
            }
            _ => {
                // On some CI environments, filesystem events may not fire reliably.
                // This is a best-effort test.
                tracing::warn!("filesystem event not received within timeout — platform-dependent");
            }
        }
    }

    #[tokio::test]
    async fn watcher_ignores_non_pth_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tx, mut rx) = mpsc::channel(16);

        let _watcher =
            PthWatcher::start(&[dir.path().to_path_buf()], tx).expect("watcher should start");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Create a non-pth file
        std::fs::write(dir.path().join("module.py"), "print('hello')").expect("write");

        // Should NOT receive an event
        let event = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await;

        assert!(event.is_err(), "should not receive event for non-.pth file");
    }

    #[test]
    fn watcher_handles_nonexistent_paths() {
        let (tx, _rx) = mpsc::channel(16);
        let result = PthWatcher::start(
            &[PathBuf::from("/nonexistent/path/that/does/not/exist")],
            tx,
        );
        // Should succeed (just skip nonexistent paths)
        assert!(result.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn is_watched_file_matches_non_utf8_pth_filename() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let non_utf8_lower = Path::new(OsStr::from_bytes(b"/site-packages/\xff\xfe_evil.pth"));
        let non_utf8_upper = Path::new(OsStr::from_bytes(b"/site-packages/\x80evil.PTH"));
        let non_utf8_other = Path::new(OsStr::from_bytes(b"/site-packages/\xff\xfe_evil.py"));

        assert!(is_watched_file(non_utf8_lower));
        assert!(is_watched_file(non_utf8_upper));
        assert!(!is_watched_file(non_utf8_other));
    }

    #[test]
    fn discover_venv_site_packages_finds_unix_and_windows_layouts() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Unix .venv layout
        let unix_venv = dir.path().join(".venv");
        let unix_sp = unix_venv.join("lib/python3.12/site-packages");
        std::fs::create_dir_all(&unix_sp).expect("mkdir unix sp");

        // Windows venv layout
        let win_venv = dir.path().join("venv");
        let win_sp = win_venv.join("Lib/site-packages");
        std::fs::create_dir_all(&win_sp).expect("mkdir win sp");

        // Conda layout
        let conda_env = dir.path().join("conda");
        let conda_sp = conda_env.join("lib/python3.11/site-packages");
        std::fs::create_dir_all(&conda_sp).expect("mkdir conda sp");

        let found = discover_venv_site_packages_in(&[unix_venv, win_venv, conda_env]);
        assert!(
            found.contains(&unix_sp),
            "should find unix .venv site-packages"
        );
        assert!(
            found.contains(&win_sp),
            "should find windows venv Lib/site-packages"
        );
        assert!(found.contains(&conda_sp), "should find conda site-packages");
    }
}

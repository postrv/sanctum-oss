//! Quarantine protocol for suspicious files.
//!
//! Quarantined files are moved to a secure directory, replaced with empty
//! stubs at the original location, and tracked with metadata for review.
//!
//! # State machine
//!
//! ```text
//! Active  →  Restored  (via approve/restore)
//! Active  →  Deleted   (via delete)
//! Active  →  Active    (via report — no state change)
//! Deleted    is terminal (no further transitions)
//! ```

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use sanctum_types::errors::SentinelError;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Metadata stored alongside a quarantined file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineMetadata {
    /// Original filesystem path.
    pub original_path: PathBuf,
    /// SHA-256 hash of the original content.
    pub content_hash: String,
    /// PID of the process that created the file, if known.
    pub creator_pid: Option<u32>,
    /// Human-readable reason for quarantine.
    pub reason: String,
    /// When the file was quarantined.
    #[serde(default = "OffsetDateTime::now_utc")]
    #[serde(with = "time::serde::rfc3339")]
    pub quarantined_at: OffsetDateTime,
}

/// A quarantined file entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// Unique identifier for this quarantine entry.
    pub id: String,
    /// Path where the quarantined file is stored.
    pub quarantine_path: PathBuf,
    /// Metadata about the quarantined file.
    pub metadata: QuarantineMetadata,
    /// When the file was quarantined.
    #[serde(with = "time::serde::rfc3339")]
    pub quarantined_at: OffsetDateTime,
    /// Current state.
    pub state: QuarantineState,
}

/// State of a quarantine entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum QuarantineState {
    /// File is in quarantine, awaiting review.
    Active,
    /// File has been restored to its original location.
    Restored,
    /// File has been permanently deleted.
    Deleted,
}

/// Actions that can be taken on a quarantine entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum QuarantineAction {
    /// Approve: restore the file to its original location.
    Approve,
    /// Delete: permanently remove the quarantined file.
    Delete,
    /// Report: flag for further investigation (no state change).
    Report,
}

impl QuarantineState {
    /// Apply an action to this state, returning the new state.
    ///
    /// # Errors
    ///
    /// Returns an error if the state is terminal (`Deleted`).
    pub fn apply(self, action: QuarantineAction) -> Result<Self, SentinelError> {
        if self == Self::Deleted {
            return Err(SentinelError::QuarantineEntryNotFound {
                id: "terminal state".to_string(),
            });
        }

        Ok(match action {
            QuarantineAction::Approve => Self::Restored,
            QuarantineAction::Delete => Self::Deleted,
            QuarantineAction::Report => self, // no state change
        })
    }
}

/// Validate that a user-supplied quarantine ID is safe.
///
/// Rejects IDs that contain path separators, `..` components, or are empty,
/// and verifies the resolved path stays within the quarantine directory.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidQuarantineId`] if the ID is malformed or
/// would resolve outside the quarantine directory.
fn validate_id(id: &str, quarantine_dir: &Path) -> Result<(), SentinelError> {
    if let Some(reason) = invalid_quarantine_id_reason(id) {
        return Err(SentinelError::InvalidQuarantineId {
            id: id.to_string(),
            reason: reason.to_string(),
        });
    }

    // Canonicalization check: the resolved path must start with the
    // quarantine directory.  We use the joined path and verify its
    // parent is exactly `quarantine_dir` (since valid IDs are plain
    // filenames).  When the quarantine directory exists on disk we
    // additionally compare canonical paths.
    let resolved = quarantine_dir.join(id);

    if let (Ok(canon_dir), Ok(canon_resolved)) =
        (quarantine_dir.canonicalize(), resolved.canonicalize())
    {
        if !canon_resolved.starts_with(&canon_dir) {
            return Err(SentinelError::InvalidQuarantineId {
                id: id.to_string(),
                reason: "resolved path escapes quarantine directory".to_string(),
            });
        }
    }

    Ok(())
}

fn invalid_quarantine_id_reason(id: &str) -> Option<&'static str> {
    if id.is_empty() {
        return Some("ID must not be empty");
    }

    if id == "." {
        return Some("ID must not be '.'");
    }

    let bytes = id.as_bytes();
    if bytes.contains(&0) {
        return Some("ID must not contain null bytes");
    }

    if bytes.contains(&b'/') || bytes.contains(&b'\\') {
        return Some("ID must not contain path separators");
    }

    if bytes.windows(2).any(|pair| pair == b"..") {
        return Some("ID must not contain '..' components");
    }

    if id
        .len()
        .checked_sub(5)
        .and_then(|start| id.as_bytes().get(start..))
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".json"))
    {
        return Some("ID must not end with '.json'");
    }

    None
}

/// Directories that are never valid restore targets (stored lowercase with `/`
/// separators for case-insensitive matching).
const SENSITIVE_PREFIXES: &[&str] = &[
    "/etc",
    "/private/etc",
    "/private/var",
    "/var/spool/cron",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/system",
    "/library",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata/microsoft/windows/start menu/programs/startup",
];

/// Home-directory / user-profile patterns that are never valid restore targets
/// (stored lowercase with `/` separators).
const SENSITIVE_HOME_PATTERNS: &[&str] = &[
    "/.ssh/",
    "/.bashrc",
    "/.bash_profile",
    "/.profile",
    "/.zshrc",
    "/.zprofile",
    "/.zshenv",
    "/.config/autostart",
    "/.local/bin/",
    "/library/launchagents",
    "/.aws/",
    "/.gnupg/",
    "/start menu/programs/startup",
];

/// Check whether `path` targets a sensitive system or user directory.
///
/// Normalises path separators to `/` and compares ASCII-lowercased strings on
/// case-insensitive platforms (and for known sensitive system paths) so case
/// variants like `/ETC/passwd`, `/Library/LaunchAgents`, or `c:\WINDOWS` are
/// rejected consistently.
fn is_sensitive_restore_path(path: &Path) -> Option<&'static str> {
    let raw = path.to_string_lossy();
    let normalized = raw.replace('\\', "/");
    // Always lowercase on macOS/Windows, and also lowercase for sensitive path
    // checks across platforms so case tricks never bypass protection.
    let lowercase = normalized.to_ascii_lowercase();
    // Windows canonicalization uses the verbatim drive prefix for ordinary local paths.
    let cmp = lowercase.strip_prefix("//?/").unwrap_or(&lowercase);

    for &prefix in SENSITIVE_PREFIXES {
        let matches_prefix = cmp == prefix || cmp.starts_with(&format!("{prefix}/"));
        if matches_prefix {
            // On macOS, per-user `$TMPDIR` resolves to `/private/var/folders/...`.
            // Allow `/private/var/folders/` while blocking all other `/private/var`
            // system paths (e.g. `/private/var/root`, `/private/var/spool`, `/private/var/db`).
            if prefix == "/private/var" && cmp.starts_with("/private/var/folders/") {
                continue;
            }
            return Some("restore path targets sensitive directory");
        }
    }

    for &pattern in SENSITIVE_HOME_PATTERNS {
        if cmp.contains(pattern) {
            return Some("restore path targets sensitive home directory location");
        }
        // Also catch exact directory target without trailing slash (e.g. `~/.ssh`, `~/.aws`, `~/.gnupg`)
        if let Some(trimmed) = pattern.strip_suffix('/') {
            if cmp.ends_with(trimmed) {
                return Some("restore path targets sensitive home directory location");
            }
        }
    }

    None
}

/// Resolve `path` by canonicalising its nearest existing ancestor directory and
/// re-attaching any non-existent trailing path components. This defeats parent
/// symlink bypasses (e.g. `/tmp/link_to_etc/cron.d/evil`).
fn resolve_with_canonical_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let mut tail = Vec::new();
    let mut current = path;
    while let Some(parent) = current.parent() {
        if let Some(name) = current.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.exists() {
            if let Ok(mut canon) = fs::canonicalize(parent) {
                for component in tail.into_iter().rev() {
                    canon.push(component);
                }
                return canon;
            }
            break;
        }
        current = parent;
    }

    path.to_path_buf()
}

/// Validate that a restore path is safe to write to.
/// Rejects paths that are non-absolute, contain traversal components,
/// or target sensitive system directories (including via parent symlinks).
fn validate_restore_path(path: &Path) -> Result<(), SentinelError> {
    // Reject sensitive system/home directories early (even for Windows-style
    // paths passed on non-Windows platforms).
    if let Some(reason) = is_sensitive_restore_path(path) {
        return Err(SentinelError::Quarantine {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{reason}: {}", path.display()),
            ),
        });
    }

    // Must be absolute
    if !path.is_absolute() {
        return Err(SentinelError::Quarantine {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("restore path must be absolute: {}", path.display()),
            ),
        });
    }

    // Check for path traversal components
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(SentinelError::Quarantine {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("restore path contains traversal: {}", path.display()),
                ),
            });
        }
    }

    // Canonicalise existing ancestor parent directories to block parent-symlink bypasses
    let resolved = resolve_with_canonical_ancestor(path);
    if let Some(reason) = is_sensitive_restore_path(&resolved) {
        return Err(SentinelError::Quarantine {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{reason} (resolved to {}): {}",
                    resolved.display(),
                    path.display()
                ),
            ),
        });
    }

    Ok(())
}

/// Compare two strings in constant time to prevent timing side-channel attacks.
///
/// Returns `true` if both strings have the same length and contain identical bytes.
fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Copy and hash one snapshot in fixed-size blocks. Stop if the file length
/// changes during capture, including when another process keeps appending.
fn copy_snapshot(path: &Path, output: &mut fs::File) -> io::Result<String> {
    use sha2::{Digest, Sha256};

    let file = crate::open_regular_file(path)?;
    let length = file.metadata()?.len();
    let mut input = file.take(length.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let count = match input.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        let chunk = &buffer[..count];
        output.write_all(chunk)?;
        hasher.update(chunk);
        written += count as u64;
    }
    if written != length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file length changed during capture",
        ));
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Stage a verified restore on the specified filesystem before publishing it.
fn restore_snapshot(source: &Path, dest: &Path, hash: &str, staging_dir: &Path) -> io::Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(staging_dir)?;
    let actual_hash = copy_snapshot(source, temp.as_file_mut())?;
    if !constant_time_eq(&actual_hash, hash) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "quarantined file has been tampered with: content hash mismatch",
        ));
    }
    temp.as_file().sync_all()?;
    temp.persist(dest)?;
    Ok(())
}

/// Persisted JSON wrapper around [`QuarantineMetadata`] that optionally records
/// the target of a quarantined symlink without altering the public struct layout.
#[derive(Serialize)]
struct PersistedQuarantineMetadata<'a> {
    #[serde(flatten)]
    metadata: &'a QuarantineMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    symlink_target: Option<String>,
}

/// Process-wide counter to ensure quarantine ID uniqueness.
static QUARANTINE_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Quarantine manager.
pub struct Quarantine {
    /// Directory where quarantined files are stored.
    quarantine_dir: PathBuf,
}

impl Quarantine {
    /// Create a new quarantine manager.
    ///
    /// Creates the quarantine directory if it doesn't exist.
    #[must_use]
    pub const fn new(quarantine_dir: PathBuf) -> Self {
        Self { quarantine_dir }
    }

    /// Build the metadata JSON path for `id` by appending `.json` directly
    /// (never using `with_extension("json")`, which truncates dot-containing
    /// stems like `zope.interface`).
    fn metadata_path(&self, id: &str) -> PathBuf {
        self.quarantine_dir.join(format!("{id}.json"))
    }

    /// Quarantine a file: move it to the quarantine directory and replace
    /// with an empty stub.
    ///
    /// If `path` is a symlink, the symlink target is recorded in metadata,
    /// the symlink is unlinked without touching its target, and an empty
    /// regular file stub is placed at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, moved, or the stub
    /// cannot be written (e.g., read-only directory).
    #[allow(clippy::too_many_lines)]
    pub fn quarantine_file(
        &self,
        path: &Path,
        metadata: &QuarantineMetadata,
    ) -> Result<QuarantineEntry, SentinelError> {
        let storage_error = |source| SentinelError::Quarantine {
            path: self.quarantine_dir.clone(),
            source,
        };
        let original_error = |source| SentinelError::Quarantine {
            path: path.to_path_buf(),
            source,
        };
        if let Some(parent) = self.quarantine_dir.parent() {
            fs::create_dir_all(parent).map_err(storage_error)?;
        }
        sanctum_types::fs_safety::ensure_secure_dir(&self.quarantine_dir).map_err(storage_error)?;

        // Generate unique ID — use file stem (without extension).
        let raw_stem = path.file_stem().map_or_else(
            || "unknown".to_string(),
            |n| n.to_string_lossy().to_string(),
        );
        // Sanitize: only allow alphanumeric, dot, hyphen, underscore; cap at 64 chars
        let file_stem: String = raw_stem
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(64)
            .collect();
        let file_stem = if file_stem.is_empty() || file_stem == "." || file_stem.contains("..") {
            "unknown".to_string()
        } else {
            file_stem
        };
        let now = OffsetDateTime::now_utc();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let counter = QUARANTINE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!(
            "{}-{}-{:08x}-{:04x}",
            now.format(time::macros::format_description!(
                "[year][month][day]-[hour][minute][second]"
            ))
            .map_err(|e| SentinelError::Quarantine {
                path: path.to_owned(),
                source: std::io::Error::other(e)
            })?,
            file_stem,
            nanos,
            counter
        );

        let quarantine_path = self.quarantine_dir.join(&id);

        let original = fs::symlink_metadata(path).map_err(original_error)?;
        let mut snapshot =
            tempfile::NamedTempFile::new_in(&self.quarantine_dir).map_err(storage_error)?;
        let mut metadata_with_time = metadata.clone();
        metadata_with_time.quarantined_at = OffsetDateTime::now_utc();
        let symlink_target = if original.file_type().is_symlink() {
            let target = fs::read_link(path)
                .map_err(original_error)?
                .display()
                .to_string();
            let record = format!("# quarantined symlink -> {}\n", target.escape_default());
            snapshot
                .write_all(record.as_bytes())
                .map_err(storage_error)?;
            metadata_with_time.content_hash = crate::pth::analyser::content_hash(record.as_bytes());
            metadata_with_time.reason = format!("{} (symlink target: {target})", metadata.reason);
            Some(target)
        } else {
            metadata_with_time.content_hash =
                copy_snapshot(path, snapshot.as_file_mut()).map_err(original_error)?;
            None
        };
        snapshot.as_file().sync_all().map_err(storage_error)?;

        let persisted = PersistedQuarantineMetadata {
            metadata: &metadata_with_time,
            symlink_target,
        };
        let mut meta_file =
            tempfile::NamedTempFile::new_in(&self.quarantine_dir).map_err(storage_error)?;
        serde_json::to_writer_pretty(&mut meta_file, &persisted)
            .map_err(|e| storage_error(io::Error::from(e)))?;
        meta_file.as_file().sync_all().map_err(storage_error)?;

        let parent = path.parent().ok_or_else(|| {
            original_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file has no parent",
            ))
        })?;
        let stub = tempfile::NamedTempFile::new_in(parent).map_err(original_error)?;
        #[cfg(unix)]
        if original.is_file() {
            use std::os::unix::fs::PermissionsExt;
            let mode = original.permissions().mode() & 0o777;
            stub.as_file()
                .set_permissions(fs::Permissions::from_mode(mode))
                .map_err(original_error)?;
        }
        stub.as_file().sync_all().map_err(original_error)?;

        snapshot
            .persist_noclobber(&quarantine_path)
            .map_err(|e| storage_error(e.error))?;
        let meta_path = self.metadata_path(&id);
        if let Err(e) = meta_file.persist_noclobber(&meta_path) {
            let _ = fs::remove_file(&quarantine_path);
            return Err(storage_error(e.error));
        }

        // Replace the directory entry atomically. Other hard links to the
        // original inode and targets of symlinks retain their contents.
        if let Err(e) = stub.persist(path) {
            let _ = fs::remove_file(&meta_path);
            let _ = fs::remove_file(&quarantine_path);
            return Err(original_error(e.error));
        }

        let quarantined_at = metadata_with_time.quarantined_at;
        Ok(QuarantineEntry {
            id,
            quarantine_path,
            metadata: metadata_with_time,
            quarantined_at,
            state: QuarantineState::Active,
        })
    }

    /// Restore a quarantined file to its original location.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry cannot be found or the file cannot be restored.
    pub fn restore(&self, id: &str) -> Result<(), SentinelError> {
        validate_id(id, &self.quarantine_dir)?;
        let quarantine_path = self.quarantine_dir.join(id);
        let meta_path = self.metadata_path(id);

        // Read metadata to find original path
        let meta_str = fs::read_to_string(&meta_path)
            .map_err(|_| SentinelError::QuarantineEntryNotFound { id: id.to_string() })?;
        let metadata: QuarantineMetadata = serde_json::from_str(&meta_str)
            .map_err(|_| SentinelError::QuarantineEntryNotFound { id: id.to_string() })?;

        // Validate the restore path before writing
        validate_restore_path(&metadata.original_path)?;

        // Reject restore if the target path is now a symlink (symlink-swap
        // attack prevention).  While rename() replaces a symlink rather than
        // following it, rejecting this case is defence-in-depth.
        let is_symlink = metadata
            .original_path
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            return Err(SentinelError::Quarantine {
                path: metadata.original_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "restore target is a symlink — aborting to prevent symlink attack",
                ),
            });
        }

        let restore = |staging_dir: &Path| {
            restore_snapshot(
                &quarantine_path,
                &metadata.original_path,
                &metadata.content_hash,
                staging_dir,
            )
        };
        restore(&self.quarantine_dir)
            .or_else(|e| {
                if e.kind() == io::ErrorKind::CrossesDevices {
                    if let Some(parent) = metadata.original_path.parent() {
                        return restore(parent);
                    }
                }
                Err(e)
            })
            .map_err(|source| SentinelError::Quarantine {
                path: metadata.original_path.clone(),
                source,
            })?;

        // Clean up quarantine files
        let _ = fs::remove_file(&quarantine_path);
        let _ = fs::remove_file(&meta_path);

        Ok(())
    }

    /// Permanently delete a quarantined file.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry cannot be found.
    pub fn delete(&self, id: &str) -> Result<(), SentinelError> {
        validate_id(id, &self.quarantine_dir)?;
        let quarantine_path = self.quarantine_dir.join(id);
        let meta_path = self.metadata_path(id);

        // Remove the quarantined file directly; treat NotFound as "entry not found"
        match fs::remove_file(&quarantine_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SentinelError::QuarantineEntryNotFound { id: id.to_string() });
            }
            Err(e) => {
                return Err(SentinelError::Quarantine {
                    path: quarantine_path,
                    source: e,
                });
            }
        }

        // Best-effort removal of metadata file
        let _ = fs::remove_file(&meta_path);

        Ok(())
    }

    /// List all quarantined entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the quarantine directory cannot be read.
    pub fn list(&self) -> Result<Vec<QuarantineEntry>, SentinelError> {
        if !self.quarantine_dir.exists() {
            return Ok(Vec::new());
        }

        let mut entries = Vec::new();

        let dir_entries =
            fs::read_dir(&self.quarantine_dir).map_err(|e| SentinelError::Quarantine {
                path: self.quarantine_dir.clone(),
                source: e,
            })?;

        for entry in dir_entries.flatten() {
            let path = entry.path();
            let Some(id) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|s| s.strip_suffix(".json"))
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            match fs::read_to_string(&path) {
                Ok(meta_str) => match serde_json::from_str::<QuarantineMetadata>(&meta_str) {
                    Ok(metadata) => {
                        let quarantined_at = metadata.quarantined_at;
                        entries.push(QuarantineEntry {
                            id: id.clone(),
                            quarantine_path: self.quarantine_dir.join(&id),
                            metadata,
                            quarantined_at,
                            state: QuarantineState::Active,
                        });
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %path.display(),
                            %e,
                            "corrupted quarantine metadata — entry will not appear in list"
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        %e,
                        "failed to read quarantine metadata"
                    );
                }
            }
        }

        Ok(entries)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn default_meta(path: &Path) -> QuarantineMetadata {
        QuarantineMetadata {
            original_path: path.to_path_buf(),
            content_hash: "sha256:test".into(),
            creator_pid: Some(12345),
            reason: "test quarantine".into(),
            quarantined_at: OffsetDateTime::now_utc(),
        }
    }

    /// Create metadata with the correct SHA-256 hash for the given content.
    fn meta_with_hash(path: &Path, content: &[u8]) -> QuarantineMetadata {
        QuarantineMetadata {
            original_path: path.to_path_buf(),
            content_hash: crate::pth::analyser::content_hash(content),
            creator_pid: Some(12345),
            reason: "test quarantine".into(),
            quarantined_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn quarantine_moves_file_to_quarantine_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "import base64;exec(...)").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let result = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine should succeed");

        // Original replaced with empty stub
        assert!(pth_path.exists());
        assert_eq!(fs::read_to_string(&pth_path).expect("read"), "");

        // Quarantined copy exists
        assert!(result.quarantine_path.exists());

        // Metadata file exists
        let meta_path = q.metadata_path(&result.id);
        assert!(meta_path.exists());
    }

    #[test]
    fn quarantine_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "exec(...)").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        q.quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("first quarantine");

        // Second quarantine of the now-empty stub
        let result = q.quarantine_file(&pth_path, &default_meta(&pth_path));
        assert!(result.is_ok());
    }

    #[test]
    fn quarantine_restore_puts_file_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("legit.pth");
        let content = "import setuptools";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content.as_bytes()))
            .expect("quarantine");

        q.restore(&entry.id).expect("restore should succeed");
        assert_eq!(fs::read_to_string(&pth_path).expect("read"), content);
    }

    #[test]
    fn quarantine_delete_removes_quarantined_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "exec(...)").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");

        q.delete(&entry.id).expect("delete should succeed");
        assert!(!entry.quarantine_path.exists());
        // Original still has empty stub
        assert_eq!(fs::read_to_string(&pth_path).expect("read"), "");
    }

    #[test]
    fn quarantine_list_returns_all_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        for i in 0..3 {
            let path = dir.path().join(format!("evil_{i}.pth"));
            fs::write(&path, "exec(...)").expect("write");
            q.quarantine_file(&path, &default_meta(&path))
                .expect("quarantine");
        }

        assert_eq!(q.list().expect("list").len(), 3);
    }

    #[test]
    fn quarantine_state_transitions() {
        let active = QuarantineState::Active;

        assert_eq!(
            active.apply(QuarantineAction::Approve).expect("approve"),
            QuarantineState::Restored
        );
        assert_eq!(
            active.apply(QuarantineAction::Delete).expect("delete"),
            QuarantineState::Deleted
        );
        assert_eq!(
            active.apply(QuarantineAction::Report).expect("report"),
            QuarantineState::Active
        );

        // Deleted is terminal
        let deleted = QuarantineState::Deleted;
        assert!(deleted.apply(QuarantineAction::Approve).is_err());
    }

    #[test]
    fn restore_rejects_path_traversal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        let result = q.restore("../../etc/passwd");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SentinelError::InvalidQuarantineId { .. }),
            "expected InvalidQuarantineId, got: {err:?}"
        );
    }

    #[test]
    fn delete_rejects_path_traversal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        let result = q.delete("../secret");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SentinelError::InvalidQuarantineId { .. }),
            "expected InvalidQuarantineId, got: {err:?}"
        );
    }

    #[test]
    fn restore_accepts_valid_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("legit.pth");
        let content = "import setuptools";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content.as_bytes()))
            .expect("quarantine");

        // A valid ID produced by quarantine_file should be accepted
        let result = q.restore(&entry.id);
        assert!(result.is_ok(), "valid ID should be accepted: {result:?}");
        assert_eq!(fs::read_to_string(&pth_path).expect("read"), content);
    }

    #[test]
    fn rejects_ids_with_backslashes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        let result = q.restore("..\\..\\etc\\passwd");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SentinelError::InvalidQuarantineId { .. }),
            "expected InvalidQuarantineId, got: {err:?}"
        );

        let result = q.delete("..\\secret");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SentinelError::InvalidQuarantineId { .. }),
            "expected InvalidQuarantineId, got: {err:?}"
        );
    }

    #[test]
    fn rejects_empty_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        let result = q.restore("");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, SentinelError::InvalidQuarantineId { .. }),
            "expected InvalidQuarantineId, got: {err:?}"
        );
    }

    #[test]
    fn restore_rejects_sensitive_system_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "payload").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");

        // Tamper with metadata to set original_path to /etc/passwd
        let meta_path = q.metadata_path(&entry.id);
        let meta_str = fs::read_to_string(&meta_path).expect("read meta");
        let mut metadata: QuarantineMetadata = serde_json::from_str(&meta_str).expect("parse meta");
        metadata.original_path = PathBuf::from("/etc/passwd");
        let tampered = serde_json::to_string_pretty(&metadata).expect("serialize");
        fs::write(&meta_path, tampered).expect("write tampered meta");

        let result = q.restore(&entry.id);
        assert!(result.is_err(), "should reject sensitive path");
    }

    #[test]
    fn restore_rejects_relative_path_in_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "payload").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");

        // Tamper with metadata to set a relative path
        let meta_path = q.metadata_path(&entry.id);
        let meta_str = fs::read_to_string(&meta_path).expect("read meta");
        let mut metadata: QuarantineMetadata = serde_json::from_str(&meta_str).expect("parse meta");
        metadata.original_path = PathBuf::from("relative/path/file.txt");
        let tampered = serde_json::to_string_pretty(&metadata).expect("serialize");
        fs::write(&meta_path, tampered).expect("write tampered meta");

        let result = q.restore(&entry.id);
        assert!(result.is_err(), "should reject relative path");
    }

    #[test]
    fn restore_rejects_path_traversal_in_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "payload").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");

        // Tamper with metadata to include traversal
        let meta_path = q.metadata_path(&entry.id);
        let meta_str = fs::read_to_string(&meta_path).expect("read meta");
        let mut metadata: QuarantineMetadata = serde_json::from_str(&meta_str).expect("parse meta");
        metadata.original_path = PathBuf::from("/tmp/../../../etc/passwd");
        let tampered = serde_json::to_string_pretty(&metadata).expect("serialize");
        fs::write(&meta_path, tampered).expect("write tampered meta");

        let result = q.restore(&entry.id);
        assert!(result.is_err(), "should reject path with traversal");
    }

    #[test]
    fn restore_accepts_valid_restore_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("legit.pth");
        let content = "safe content";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content.as_bytes()))
            .expect("quarantine");

        // The original_path in metadata should be valid (temp dir)
        let result = q.restore(&entry.id);
        assert!(
            result.is_ok(),
            "valid temp path should be accepted: {result:?}"
        );
        assert_eq!(fs::read_to_string(&pth_path).expect("read"), content);
    }

    #[test]
    fn quarantine_ids_are_unique_in_rapid_succession() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        let path1 = dir.path().join("file1.pth");
        let path2 = dir.path().join("file2.pth");
        fs::write(&path1, "content1").expect("write");
        fs::write(&path2, "content2").expect("write");

        let entry1 = q
            .quarantine_file(&path1, &default_meta(&path1))
            .expect("quarantine 1");
        let entry2 = q
            .quarantine_file(&path2, &default_meta(&path2))
            .expect("quarantine 2");

        assert_ne!(
            entry1.id, entry2.id,
            "IDs should differ: {} vs {}",
            entry1.id, entry2.id
        );
    }

    #[test]
    fn quarantine_ids_unique_same_stem_rapid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        // Quarantine the same file twice in rapid succession
        let path1 = dir.path().join("evil.pth");
        fs::write(&path1, "content1").expect("write");

        let entry1 = q
            .quarantine_file(&path1, &default_meta(&path1))
            .expect("quarantine 1");

        // Re-create the file for second quarantine
        fs::write(&path1, "content2").expect("write");
        let entry2 = q
            .quarantine_file(&path1, &default_meta(&path1))
            .expect("quarantine 2");

        assert_ne!(
            entry1.id, entry2.id,
            "IDs for same-stem files quarantined rapidly must differ: {} vs {}",
            entry1.id, entry2.id
        );
    }

    #[test]
    fn restore_fails_when_quarantined_content_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("victim.pth");
        fs::write(&pth_path, "original content").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");

        // Delete the quarantined content file (but leave the .json metadata).
        fs::remove_file(&entry.quarantine_path).expect("delete quarantine content");
        assert!(!entry.quarantine_path.exists());

        // Restore should fail because the quarantined content is gone.
        let result = q.restore(&entry.id);
        assert!(
            result.is_err(),
            "restore should fail when quarantined file is deleted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_dir_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "exec(...)").expect("write");

        let q_dir = dir.path().join("quarantine");
        let q = Quarantine::new(q_dir.clone());
        q.quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine should succeed");

        let mode = fs::metadata(&q_dir)
            .expect("quarantine dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o700,
            "quarantine dir should be owner-only (0o700), got {mode:#o}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_file_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("evil.pth");
        fs::write(&pth_path, "exec(...)").expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine should succeed");

        let mode = fs::metadata(&entry.quarantine_path)
            .expect("quarantine file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "quarantine file should be owner-read/write only (0o600), got {mode:#o}"
        );
    }

    #[test]
    fn quarantine_id_sanitizes_malicious_file_stem() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        // File with special chars that are valid on all platforms but should be stripped
        let malicious_name = "evil;rm -rf ~;echo pwned.pth";
        let pth_path = dir.path().join(malicious_name);
        fs::write(&pth_path, "payload").expect("write test file");

        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine should succeed with malicious filename");

        // The ID should contain only safe characters (alphanumeric, dot, hyphen, underscore, date separators)
        for ch in entry.id.chars() {
            assert!(
                ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'),
                "quarantine ID contains unsafe character: {ch:?} in ID: {}",
                entry.id
            );
        }
    }

    #[test]
    fn oversized_file_quarantine_restore_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("huge.pth");
        // Create a file just over 1MB
        let content = vec![b'x'; 1_048_577];
        fs::write(&pth_path, &content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");
        assert_eq!(fs::metadata(&pth_path).expect("stub").len(), 0);
        q.restore(&entry.id).expect("restore");
        assert_eq!(fs::read(&pth_path).expect("restored snapshot"), content);
    }

    #[test]
    fn quarantine_accepts_file_at_size_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("maxsize.pth");
        // Create a file exactly at 1MB
        let content = vec![b'x'; 1_048_576];
        fs::write(&pth_path, &content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let result = q.quarantine_file(&pth_path, &default_meta(&pth_path));
        assert!(result.is_ok(), "should accept file exactly at 1MB limit");
    }

    #[test]
    fn restore_fails_when_parent_directory_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Create a nested directory structure and a file inside it.
        let nested_dir = dir.path().join("subdir").join("nested");
        fs::create_dir_all(&nested_dir).expect("create dirs");
        let pth_path = nested_dir.join("target.pth");
        let content = b"payload";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content))
            .expect("quarantine");

        // Remove the entire parent directory tree so the original path
        // can no longer be written to.
        fs::remove_dir_all(dir.path().join("subdir")).expect("remove parent dir");
        assert!(!nested_dir.exists());

        // Restore should fail because the parent directory is gone.
        let result = q.restore(&entry.id);
        assert!(
            result.is_err(),
            "restore should fail when parent directory is deleted"
        );
    }

    // ── F1 test: delete on non-existent ID ──────────────────────────────

    #[test]
    fn delete_nonexistent_id_returns_not_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        // Create the quarantine directory so the ID is technically valid
        fs::create_dir_all(dir.path().join("quarantine")).expect("mkdir");

        let result = q.delete("nonexistent-id-12345");
        assert!(result.is_err(), "delete of non-existent ID should fail");
        let err = result.unwrap_err();
        assert!(
            matches!(err, SentinelError::QuarantineEntryNotFound { .. }),
            "expected QuarantineEntryNotFound, got: {err:?}"
        );
    }

    // ── F2 test: quarantine_file reads content correctly via single fd ───

    #[test]
    fn quarantine_file_reads_content_via_single_fd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("test.pth");
        let content = "import os; exec('malicious')";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine should succeed");

        // Verify the quarantined file has the correct content
        let quarantined_content =
            fs::read_to_string(&entry.quarantine_path).expect("read quarantined");
        assert_eq!(quarantined_content, content);

        // Verify the original was replaced with an empty stub
        let stub_content = fs::read_to_string(&pth_path).expect("read stub");
        assert!(stub_content.is_empty(), "original should be empty stub");
    }

    // ── F4 test: restore fails when content hash doesn't match ──────────

    #[test]
    fn restore_fails_when_content_hash_tampered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("target.pth");
        let content = "original payload";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content.as_bytes()))
            .expect("quarantine");

        // Tamper with the quarantined file content
        fs::write(&entry.quarantine_path, "tampered payload").expect("tamper");

        // Restore should fail because the hash no longer matches
        let result = q.restore(&entry.id);
        assert!(
            result.is_err(),
            "restore should fail when content has been tampered with"
        );
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("tampered"),
            "error should mention tampering, got: {err_msg}"
        );
    }

    // ── M1 test: list logs warning for corrupted metadata ────────────────

    #[test]
    fn list_skips_corrupted_metadata_and_returns_valid_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q_dir = dir.path().join("quarantine");
        fs::create_dir_all(&q_dir).expect("mkdir");

        // Create a valid quarantine entry
        let pth_path = dir.path().join("valid.pth");
        fs::write(&pth_path, "safe content").expect("write");
        let q = Quarantine::new(q_dir.clone());
        q.quarantine_file(&pth_path, &default_meta(&pth_path))
            .expect("quarantine");

        // Write a corrupted metadata file alongside (invalid JSON)
        let corrupt_meta = q_dir.join("corrupted-entry.json");
        fs::write(&corrupt_meta, "this is not valid json {{{").expect("write corrupt");

        // List should succeed and return only the valid entry, skipping the corrupted one
        let entries = q.list().expect("list should succeed");
        assert_eq!(entries.len(), 1, "only the valid entry should appear");
    }

    // ── M6 test: symlink detection ───────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn quarantine_unlinks_symlink_records_target_and_replaces_with_stub() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let real_file = dir.path().join("real.pth");
        let link_path = dir.path().join("link.pth");
        fs::write(&real_file, "payload").expect("write");

        // Create a symlink pointing to real_file
        std::os::unix::fs::symlink(&real_file, &link_path).expect("symlink");

        let q = Quarantine::new(dir.path().join("quarantine"));
        // Quarantine the symlink — must NOT fail open with ELOOP!
        let entry = q
            .quarantine_file(&link_path, &default_meta(&link_path))
            .expect("quarantine should safely neutralise symlink .pth");

        // The symlink must be replaced with an empty regular file stub
        let stub_meta = fs::symlink_metadata(&link_path).expect("stub metadata");
        assert!(
            !stub_meta.file_type().is_symlink(),
            "link_path must no longer be a symlink"
        );
        assert!(stub_meta.file_type().is_file());
        assert_eq!(fs::read_to_string(&link_path).expect("read stub"), "");

        // The real target file must remain completely untouched
        let real_content = fs::read_to_string(&real_file).expect("read");
        assert_eq!(real_content, "payload", "real file should not be modified");

        // Metadata JSON must record the symlink target and be 0o600
        let meta_path = q.metadata_path(&entry.id);
        let meta_str = fs::read_to_string(&meta_path).expect("read meta");
        assert!(
            meta_str.contains("symlink_target"),
            "metadata JSON should record symlink_target: {meta_str}"
        );
        assert!(
            entry.metadata.reason.contains("symlink target"),
            "metadata reason should record symlink target"
        );
        let meta_mode = fs::metadata(&meta_path)
            .expect("meta permissions")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(meta_mode, 0o600, "metadata file should be 0o600");
    }

    #[test]
    fn dot_stem_quarantine_list_restore_and_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pth_path = dir.path().join("zope.interface.pth");
        let content = "import zope.interface";
        fs::write(&pth_path, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content.as_bytes()))
            .expect("quarantine dot-stem file");

        // Metadata file must be `<id>.json` (not truncated at first dot)
        assert!(q.metadata_path(&entry.id).exists());
        assert!(entry.id.contains("zope.interface"));

        let listed = q.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, entry.id);

        q.restore(&entry.id).expect("restore dot-stem entry");
        assert_eq!(fs::read_to_string(&pth_path).expect("read"), content);
        assert!(q.list().expect("list after restore").is_empty());

        // Re-quarantine and delete
        let entry2 = q
            .quarantine_file(&pth_path, &meta_with_hash(&pth_path, content.as_bytes()))
            .expect("second quarantine");
        q.delete(&entry2.id).expect("delete dot-stem entry");
        assert!(!q.metadata_path(&entry2.id).exists());
    }

    #[test]
    fn validate_id_rejects_dot_and_json_suffix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let q = Quarantine::new(dir.path().join("quarantine"));

        for bad_id in [".", "entry.json", "ENTRY.JSON", "foo\0bar"] {
            let err = q.restore(bad_id).expect_err("bad ID must be rejected");
            assert!(
                matches!(err, SentinelError::InvalidQuarantineId { .. }),
                "expected InvalidQuarantineId for {bad_id:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn validate_restore_path_blocks_hardened_sensitive_paths() {
        let blocked = [
            "/private/etc/hosts",
            "/PRIVATE/ETC/passwd",
            "/private/var/spool/cron/root",
            "/private/var/root/.bashrc",
            "/var/spool/cron/crontabs/root",
            "/usr/local/bin/evil",
            "/opt/homebrew/bin/evil",
            "/Users/alice/Library/LaunchAgents/com.evil.plist",
            "/Users/alice/.aws/credentials",
            "/Users/alice/.gnupg/gpg.conf",
            "/Users/alice/.zprofile",
            "/Users/alice/.zshenv",
            r"C:\Windows\System32\evil.dll",
            r"\\?\C:\Windows\System32\evil.dll",
            r"c:\program files\app\evil.dll",
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.bat",
        ];
        for p in blocked {
            assert!(
                validate_restore_path(Path::new(p)).is_err(),
                "sensitive restore path must be rejected: {p}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn validate_restore_path_blocks_parent_symlink_escape() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link_to_etc = dir.path().join("sneaky_parent");
        std::os::unix::fs::symlink("/etc", &link_to_etc).expect("symlink to /etc");

        let target = link_to_etc.join("nonexistent_sub").join("evil.pth");
        assert!(
            validate_restore_path(&target).is_err(),
            "parent symlink pointing to /etc must be rejected"
        );
    }

    #[test]
    fn dest_temp_and_rename_fallback_writes_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("restored.pth");
        let source = dir.path().join("archive");
        fs::write(&source, b"restored payload").expect("archive");
        let hash = crate::pth::analyser::content_hash(b"restored payload");
        restore_snapshot(&source, &target, &hash, dir.path()).expect("fallback restore");
        assert_eq!(
            fs::read_to_string(&target).expect("read"),
            "restored payload"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_rejects_symlink_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_file = dir.path().join("real.pth");
        let content = "safe content";
        fs::write(&real_file, content).expect("write");

        let q = Quarantine::new(dir.path().join("quarantine"));
        let entry = q
            .quarantine_file(&real_file, &meta_with_hash(&real_file, content.as_bytes()))
            .expect("quarantine");

        // Replace the original path with a symlink (simulating a symlink-swap attack)
        let _ = fs::remove_file(&real_file);
        let target = dir.path().join("attack_target");
        fs::write(&target, "").expect("create target");
        std::os::unix::fs::symlink(&target, &real_file).expect("symlink");

        // Restore should fail because the target is now a symlink
        let result = q.restore(&entry.id);
        assert!(result.is_err(), "restore should reject symlink target");
    }

    // ── M7 test: constant-time comparison ────────────────────────────────

    #[test]
    fn constant_time_eq_matches_equal_strings() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(constant_time_eq("", ""));
        assert!(constant_time_eq("sha256:deadbeef", "sha256:deadbeef"));
    }

    #[test]
    fn constant_time_eq_rejects_different_strings() {
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(!constant_time_eq("", "a"));
        assert!(!constant_time_eq("sha256:aaaa", "sha256:bbbb"));
    }

    #[test]
    fn constant_time_eq_rejects_different_lengths() {
        assert!(!constant_time_eq("short", "longer_string"));
        assert!(!constant_time_eq("longer_string", "short"));
    }
}

// ── Kani bounded model checking proofs ──────────────────────────────────────

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proof: quarantine state machine transitions are valid.
    ///
    /// Verifies:
    /// 1. From `Active`, `Approve` -> `Restored`, `Delete` -> `Deleted`, `Report` -> `Active`
    /// 2. `Deleted` is a terminal state — applying any action returns `Err`.
    /// 3. `Restored` is not terminal — actions can still be applied.
    ///
    /// Note: `SentinelError` transitively contains `std::io::Error` whose
    /// `Box<dyn Error>` drop impl causes CBMC to spiral through recursive
    /// unwinding. We use `mem::forget` to skip the drop verification — we
    /// are testing state transitions, not `std::io::Error`'s destructor.
    #[kani::proof]
    #[kani::unwind(2)]
    fn quarantine_state_transitions() {
        let state: QuarantineState = kani::any();
        let action: QuarantineAction = kani::any();

        let result = state.apply(action);

        match state {
            QuarantineState::Deleted => {
                // Terminal state: all actions must fail.
                assert!(result.is_err());
            }
            QuarantineState::Active | QuarantineState::Restored => {
                // Non-terminal: all actions must succeed.
                assert!(result.is_ok());

                if let Ok(new_state) = &result {
                    match action {
                        QuarantineAction::Approve => {
                            assert_eq!(*new_state, QuarantineState::Restored);
                        }
                        QuarantineAction::Delete => {
                            assert_eq!(*new_state, QuarantineState::Deleted);
                        }
                        QuarantineAction::Report => {
                            // Report does not change state.
                            assert_eq!(*new_state, state);
                        }
                    }
                }
            }
        }

        // Prevent CBMC from verifying SentinelError's recursive drop impl
        // (std::io::Error -> Box<dyn Error> -> deallocate spiral).
        std::mem::forget(result);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn validate_id_rejects_traversal() {
        // Verify that the ID syntax gate always rejects:
        // 1. Empty strings
        // 2. Strings containing '/'
        // 3. Strings containing '\'
        // 4. Strings containing ".."
        let bytes: [u8; 2] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());

        // Only test valid UTF-8 and avoid filesystem canonicalization here.
        // `validate_id` calls this syntax gate before touching the filesystem;
        // unit tests cover the full path-level behavior.
        if let Ok(id) = std::str::from_utf8(&bytes[..len]) {
            let invalid = matches!(id, "" | "." | "..")
                || bytes[..len].iter().any(|b| matches!(b, 0 | b'/' | b'\\'));
            if invalid {
                assert!(invalid_quarantine_id_reason(id).is_some());
            }
        }
    }
}

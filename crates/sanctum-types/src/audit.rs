//! Audit log persistence for threat events.
//!
//! Appends `ThreatEvent` entries as NDJSON (one JSON object per line) to the
//! audit log file. This module is shared between the daemon and CLI so that
//! both can write to the same audit log without circular dependencies.
//!
//! # Safety invariants
//!
//! - File permissions: 0o600 on Unix (owner read/write only).
//! - Directory permissions: 0o700 on Unix.
//! - Writes use `O_APPEND` for POSIX-guaranteed atomicity under `PIPE_BUF`.
//! - All errors in `append_audit_event` are swallowed — audit logging must
//!   never crash the caller.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::threat::{ThreatEvent, ThreatLevel};

/// Maximum audit log file size before rotation (50 MB).
const MAX_AUDIT_LOG_BYTES: u64 = 50 * 1024 * 1024;

/// Maximum audit events per second before throttling.
const MAX_AUDIT_EVENTS_PER_SEC: u64 = 50;

/// Sliding-window rate limiter state (second boundary + count).
static AUDIT_WINDOW_START: AtomicU64 = AtomicU64::new(0);
static AUDIT_WINDOW_COUNT: AtomicU64 = AtomicU64::new(0);

/// Check whether the audit write rate limit is exceeded.
///
/// Uses a per-second window with compare-exchange reset. `Critical` events
/// always bypass rate-limiting so an attacker cannot flood low-severity events
/// to blind the audit log to critical threats.
fn should_throttle_audit(level: ThreatLevel) -> bool {
    if level == ThreatLevel::Critical {
        return false;
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let window_start = AUDIT_WINDOW_START.load(Ordering::Acquire);
    if now_secs != window_start
        && AUDIT_WINDOW_START
            .compare_exchange(window_start, now_secs, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        AUDIT_WINDOW_COUNT.store(1, Ordering::Release);
        return false;
    }

    let count = AUDIT_WINDOW_COUNT.fetch_add(1, Ordering::AcqRel);
    count >= MAX_AUDIT_EVENTS_PER_SEC
}

/// Append a threat event to the NDJSON audit log.
///
/// Creates the parent directory and file if they don't exist.
/// Sets file permissions to 0o600 on Unix.
/// Rotates the log file if it exceeds `MAX_AUDIT_LOG_BYTES` under a lockfile.
/// Rate-limited to [`MAX_AUDIT_EVENTS_PER_SEC`] non-critical events per second
/// (`Critical` events are never dropped).
///
/// **Errors are swallowed**: failures are logged via `tracing::warn` but
/// never propagated. This ensures audit logging cannot crash the daemon
/// or cause a hook to change its allow/block decision.
pub fn append_audit_event(event: &ThreatEvent, audit_path: &Path) {
    if should_throttle_audit(event.level) {
        tracing::warn!("audit log write rate limit exceeded, dropping non-critical event");
        return;
    }
    if let Err(e) = try_append_audit_event(event, audit_path) {
        tracing::warn!("failed to write audit log entry: {e}");
    }
}

/// Try to append a threat event, returning any error for the caller to handle.
///
/// Acquires an exclusive advisory lock on a sibling `.lock` file around the
/// rotation + append sequence so concurrent daemon/hook writers cannot race
/// and destroy rotated history or interleave lines larger than `PIPE_BUF`.
///
/// # Errors
///
/// Returns `std::io::Error` if directory creation, file open, serialization,
/// or write fails.
pub fn try_append_audit_event(
    event: &ThreatEvent,
    audit_path: &Path,
) -> Result<(), std::io::Error> {
    if let Some(parent) = audit_path.parent() {
        if let Some(grandparent) = parent.parent() {
            fs::create_dir_all(grandparent)?;
        }
        crate::fs_safety::ensure_secure_dir(parent)?;
    }

    let lock_file = open_audit_lock(audit_path)?;
    lock_file.lock()?;
    let result = (|| {
        maybe_rotate(audit_path)?;
        append_audit_event_inner(event, audit_path)
    })();
    // Lock is released when `lock_file` drops.
    drop(lock_file);
    result
}

/// Open (or create) the sibling advisory lockfile for an audit/resolution log.
fn open_audit_lock(log_path: &Path) -> Result<fs::File, std::io::Error> {
    let mut lock_os = log_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_os);
    crate::fs_safety::safe_append_open(&lock_path)
}

/// Rotate the audit log if it exceeds the size threshold.
///
/// Must be called while holding the sibling `.lock` file. Rejects symlinks via
/// `symlink_metadata` before renaming.
fn maybe_rotate(audit_path: &Path) -> Result<(), std::io::Error> {
    let metadata = match fs::symlink_metadata(audit_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to rotate symlinked audit log",
        ));
    }

    if metadata.len() < MAX_AUDIT_LOG_BYTES {
        return Ok(());
    }

    let mut rotated = audit_path.as_os_str().to_os_string();
    rotated.push(".1");
    let rotated_path = std::path::PathBuf::from(rotated);

    // Rename current log to .1 — on POSIX, rename() atomically replaces the target
    fs::rename(audit_path, &rotated_path)?;

    tracing::info!("rotated audit log (exceeded {} bytes)", MAX_AUDIT_LOG_BYTES);

    Ok(())
}

/// Return both rotated (`.1`, older) and current log paths in chronological order.
#[must_use]
pub fn log_paths_chronological(log_path: &Path) -> Vec<std::path::PathBuf> {
    let mut rotated_os = log_path.as_os_str().to_os_string();
    rotated_os.push(".1");
    let rotated_path = std::path::PathBuf::from(rotated_os);
    let mut paths = Vec::with_capacity(2);
    if rotated_path.exists() {
        paths.push(rotated_path);
    }
    if log_path.exists() {
        paths.push(log_path.to_path_buf());
    }
    paths
}

fn append_audit_event_inner(event: &ThreatEvent, audit_path: &Path) -> Result<(), std::io::Error> {
    // Ensure parent directory exists with secure permissions
    if let Some(parent) = audit_path.parent() {
        // Create parent directories (grandparents etc.) first
        if let Some(grandparent) = parent.parent() {
            fs::create_dir_all(grandparent)?;
        }
        // Create the final directory with restricted permissions atomically
        crate::fs_safety::ensure_secure_dir(parent)?;
    }

    // Open in append mode with O_NOFOLLOW + fchmod (symlink-safe, TOCTOU-safe)
    let mut file = crate::fs_safety::safe_append_open(audit_path)?;

    // Serialize as single JSON line
    let json = serde_json::to_string(event).map_err(std::io::Error::other)?;

    writeln!(file, "{json}")?;
    // sync_data() flushes file data without metadata (faster than sync_all).
    // This is called from the hook path where latency matters.
    file.sync_data()?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::threat::{Action, ThreatCategory, ThreatLevel};
    use std::io::BufRead;
    use std::path::PathBuf;

    fn make_test_event() -> ThreatEvent {
        ThreatEvent {
            timestamp: time::OffsetDateTime::now_utc(),
            level: ThreatLevel::Critical,
            category: ThreatCategory::PthInjection,
            description: "test threat".to_string(),
            source_path: PathBuf::from("/test/evil.pth"),
            creator_pid: Some(1234),
            creator_exe: None,
            action_taken: Action::Quarantined,
        }
    }

    #[test]
    fn appends_valid_ndjson() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");

        let event = make_test_event();
        append_audit_event(&event, &log_path);

        let content = std::fs::read_to_string(&log_path).expect("read audit log");
        let parsed: ThreatEvent = serde_json::from_str(content.trim()).expect("parse NDJSON line");

        assert_eq!(parsed.level, ThreatLevel::Critical);
        assert_eq!(parsed.category, ThreatCategory::PthInjection);
        assert_eq!(parsed.description, "test threat");
    }

    #[test]
    fn multiple_events_produce_multiple_lines() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");

        let event1 = make_test_event();
        let mut event2 = make_test_event();
        event2.level = ThreatLevel::Warning;
        event2.description = "second threat".to_string();

        append_audit_event(&event1, &log_path);
        append_audit_event(&event2, &log_path);

        let file = std::fs::File::open(&log_path).expect("open audit log");
        let reader = std::io::BufReader::new(file);
        let lines: Vec<String> = reader
            .lines()
            .collect::<Result<Vec<_>, _>>()
            .expect("read lines");

        assert_eq!(lines.len(), 2);

        let parsed1: ThreatEvent = serde_json::from_str(&lines[0]).expect("parse first line");
        let parsed2: ThreatEvent = serde_json::from_str(&lines[1]).expect("parse second line");

        assert_eq!(parsed1.level, ThreatLevel::Critical);
        assert_eq!(parsed2.level, ThreatLevel::Warning);
        assert_eq!(parsed2.description, "second threat");
    }

    #[test]
    #[cfg(unix)]
    fn audit_file_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");

        let event = make_test_event();
        append_audit_event(&event, &log_path);

        let metadata = std::fs::metadata(&log_path).expect("read file metadata");
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "audit log should have 0600 permissions");
    }

    #[test]
    fn rotates_audit_log_when_exceeding_threshold() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");
        let rotated_path = dir.path().join("audit.log.1");

        // Create a file that exceeds the rotation threshold
        {
            let mut file = std::fs::File::create(&log_path).expect("create audit log");
            let chunk = vec![b'x'; 1024];
            let iterations = (MAX_AUDIT_LOG_BYTES / 1024) + 1;
            for _ in 0..iterations {
                file.write_all(&chunk).expect("write chunk");
            }
            file.sync_all().expect("sync");
        }

        // Verify file exceeds threshold
        let size_before = std::fs::metadata(&log_path).expect("metadata").len();
        assert!(size_before >= MAX_AUDIT_LOG_BYTES);

        // Append an event, which should trigger rotation
        let event = make_test_event();
        append_audit_event(&event, &log_path);

        // The old large file should now be at .1
        assert!(rotated_path.exists(), "rotated file should exist");
        let rotated_size = std::fs::metadata(&rotated_path)
            .expect("rotated metadata")
            .len();
        assert!(
            rotated_size >= MAX_AUDIT_LOG_BYTES,
            "rotated file should contain the old data"
        );

        // The new audit.log should contain only the freshly appended event
        assert!(log_path.exists(), "new audit log should exist");
        let new_content = std::fs::read_to_string(&log_path).expect("read new audit log");
        let lines: Vec<&str> = new_content.lines().collect();
        assert_eq!(lines.len(), 1, "new audit log should have exactly 1 line");
        let parsed: ThreatEvent = serde_json::from_str(lines[0]).expect("parse new audit entry");
        assert_eq!(parsed.description, "test threat");
    }

    #[test]
    fn rotation_replaces_existing_rotated_file() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");
        let rotated_path = dir.path().join("audit.log.1");

        // Create an existing .1 file with known content
        std::fs::write(&rotated_path, "old-rotated-data").expect("write old rotated");

        // Create a file that exceeds the rotation threshold
        {
            let mut file = std::fs::File::create(&log_path).expect("create audit log");
            let chunk = vec![b'y'; 1024];
            let iterations = (MAX_AUDIT_LOG_BYTES / 1024) + 1;
            for _ in 0..iterations {
                file.write_all(&chunk).expect("write chunk");
            }
            file.sync_all().expect("sync");
        }

        let event = make_test_event();
        append_audit_event(&event, &log_path);

        // The old .1 file should have been replaced
        let rotated_content = std::fs::read(&rotated_path).expect("read rotated");
        assert_ne!(
            rotated_content, b"old-rotated-data",
            "old rotated file should have been replaced"
        );
    }

    #[test]
    fn no_rotation_when_under_threshold() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");
        let rotated_path = dir.path().join("audit.log.1");

        // Write a small audit log
        let event = make_test_event();
        append_audit_event(&event, &log_path);

        // Should NOT trigger rotation
        assert!(
            !rotated_path.exists(),
            "no rotation should occur for small files"
        );

        // Original file should still have the event
        let content = std::fs::read_to_string(&log_path).expect("read audit log");
        assert_eq!(content.lines().count(), 1);
    }

    #[test]
    fn creates_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("nested").join("subdir").join("audit.log");

        let event = make_test_event();
        append_audit_event(&event, &log_path);

        assert!(log_path.exists(), "audit log should be created");
        let content = std::fs::read_to_string(&log_path).expect("read audit log");
        let parsed: ThreatEvent = serde_json::from_str(content.trim()).expect("parse NDJSON line");
        assert_eq!(parsed.level, ThreatLevel::Critical);
    }

    #[test]
    fn try_append_returns_ok_on_success() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");

        let event = make_test_event();
        let result = try_append_audit_event(&event, &log_path);
        assert!(result.is_ok(), "try_append should succeed");

        let content = std::fs::read_to_string(&log_path).expect("read");
        let parsed: ThreatEvent = serde_json::from_str(content.trim()).expect("parse");
        assert_eq!(parsed.category, ThreatCategory::PthInjection);
    }

    #[test]
    fn append_audit_event_swallows_errors() {
        // Writing to an impossible path should not panic
        let bad_path = std::path::Path::new("/nonexistent/deeply/nested/impossible/audit.log");
        let event = make_test_event();
        // This should NOT panic — errors are swallowed
        append_audit_event(&event, bad_path);
    }

    #[test]
    fn all_threat_categories_serialise_to_audit() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("audit.log");

        let categories = [
            ThreatCategory::PthInjection,
            ThreatCategory::SiteCustomize,
            ThreatCategory::CredentialAccess,
            ThreatCategory::NetworkAnomaly,
            ThreatCategory::McpViolation,
            ThreatCategory::BudgetOverrun,
            ThreatCategory::NpmLifecycleAttack,
            ThreatCategory::DataExfiltration,
        ];

        for cat in &categories {
            let event = ThreatEvent {
                timestamp: time::OffsetDateTime::now_utc(),
                level: ThreatLevel::Warning,
                category: *cat,
                description: format!("{cat:?} test"),
                source_path: PathBuf::from("/test"),
                creator_pid: None,
                creator_exe: None,
                action_taken: Action::Logged,
            };
            let result = try_append_audit_event(&event, &log_path);
            assert!(result.is_ok(), "failed to write {cat:?} event");
        }

        // Verify all 8 lines are present and parseable
        let content = std::fs::read_to_string(&log_path).expect("read");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 8, "should have one line per category");

        for line in &lines {
            let parsed: ThreatEvent = serde_json::from_str(line).expect("parse line");
            assert_eq!(parsed.level, ThreatLevel::Warning);
        }
    }

    #[test]
    #[cfg(unix)]
    fn parent_directory_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir for test");
        let log_path = dir.path().join("secure_dir").join("audit.log");

        let event = make_test_event();
        append_audit_event(&event, &log_path);

        let parent_meta =
            std::fs::metadata(dir.path().join("secure_dir")).expect("parent metadata");
        let mode = parent_meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "parent directory should have 0700 permissions");
    }

    #[test]
    #[cfg(unix)]
    fn rejects_symlink_at_audit_path() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let target = dir.path().join("real.log");
        let link = dir.path().join("audit.log");

        // Create a real file and a symlink pointing to it
        std::fs::write(&target, "original content").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let event = make_test_event();
        // Should swallow the error (ELOOP) without writing to target
        append_audit_event(&event, &link);

        // Target file should be unmodified
        let content = std::fs::read_to_string(&target).expect("read target");
        assert_eq!(content, "original content");
    }

    #[test]
    #[cfg(unix)]
    fn try_append_returns_err_for_symlink() {
        let dir = tempfile::tempdir().expect("tempdir for test");
        let target = dir.path().join("real.log");
        let link = dir.path().join("audit.log");

        std::fs::write(&target, "original").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let event = make_test_event();
        let result = try_append_audit_event(&event, &link);
        assert!(result.is_err(), "should fail for symlink path");
    }
}

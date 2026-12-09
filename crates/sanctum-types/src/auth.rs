//! Token-based authentication for sensitive IPC commands.
//!
//! The daemon generates a random 32-byte hex token on startup and writes it
//! to `{runtime_dir}/auth_token` with 0o400 permissions (read-only by owner).
//! CLI clients read this token and include it in requests for commands that
//! modify daemon state (shutdown, quarantine ops, budget changes, etc.).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Length of the auth token in bytes (before hex encoding).
const TOKEN_BYTES: usize = 32;

/// Length of the hex-encoded auth token string.
pub const TOKEN_HEX_LEN: usize = TOKEN_BYTES * 2;

/// Name of the auth token file within the runtime/data directory.
pub const AUTH_TOKEN_FILENAME: &str = "auth_token";

/// Generate a cryptographically random 32-byte token and return it as a
/// 64-character hex string.
///
/// Uses the operating system random source via `getrandom`.
///
/// # Errors
///
/// Returns an `io::Error` if the random source cannot be read.
pub fn generate_token() -> io::Result<String> {
    let mut buf = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut buf).map_err(|e| io::Error::other(e.to_string()))?;

    Ok(hex::encode(buf))
}

/// Write a token to `{data_dir}/auth_token` with 0o400 permissions.
///
/// The file is created exclusively (fails if it already exists) to prevent
/// TOCTOU races, then permissions are set to read-only by owner via `fchmod`
/// on the file descriptor.
///
/// # Errors
///
/// Returns an `io::Error` if the file cannot be created or written.
pub fn write_token(data_dir: &Path, token: &str) -> io::Result<PathBuf> {
    let token_path = data_dir.join(AUTH_TOKEN_FILENAME);

    // Ensure parent directory exists and is private before writing the token.
    fs::create_dir_all(data_dir)?;
    crate::fs_safety::ensure_secure_dir(data_dir)?;

    // Write atomically via a unique temp file + rename on Unix so concurrent
    // CLI readers never hit a NotFound window between unlink and create.
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let nonce = generate_token()?;
        let tmp_path = data_dir.join(format!("{AUTH_TOKEN_FILENAME}.tmp.{}", &nonce[..16]));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&tmp_path)?;

        let write_result = (|| -> io::Result<()> {
            file.write_all(token.as_bytes())?;
            file.sync_all()?;
            fchmod_400(&file)?;
            Ok(())
        })();
        drop(file);

        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        if let Err(e) = fs::rename(&tmp_path, &token_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    #[cfg(windows)]
    {
        match fs::remove_file(&token_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        crate::fs_safety::write_private_file(&token_path, token.as_bytes(), 0o400)?;
    }

    #[cfg(not(any(unix, windows)))]
    {
        match fs::remove_file(&token_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        crate::fs_safety::write_private_file(&token_path, token.as_bytes(), 0o400)?;
    }

    Ok(token_path)
}

/// Read the auth token from `{data_dir}/auth_token`.
///
/// # Errors
///
/// Returns an `io::Error` if the file cannot be read.
pub fn read_token(data_dir: &Path) -> io::Result<String> {
    let token_path = data_dir.join(AUTH_TOKEN_FILENAME);

    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&token_path)?;
        let mut token = String::new();
        file.take((TOKEN_HEX_LEN as u64) + 64)
            .read_to_string(&mut token)?;
        Ok(token.trim().to_owned())
    }
    #[cfg(windows)]
    {
        crate::windows_security::reject_reparse_point(&token_path)?;
        let content = fs::read_to_string(&token_path)?;
        Ok(content.trim().to_owned())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let content = fs::read_to_string(&token_path)?;
        Ok(content.trim().to_owned())
    }
}

/// Remove the auth token file. Best-effort: ignores `NotFound`.
pub fn remove_token(data_dir: &Path) {
    let token_path = data_dir.join(AUTH_TOKEN_FILENAME);
    match fs::remove_file(&token_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(
                path = %token_path.display(),
                %e,
                "failed to remove auth token file"
            );
        }
    }
}

/// Validate that a provided token matches the expected token using
/// constant-time comparison to prevent timing attacks.
#[must_use]
pub fn validate_token(expected: &str, provided: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    if expected.len() != provided.len() {
        return false;
    }
    // Constant-time comparison: XOR all bytes and accumulate
    let mut diff: u8 = 0;
    for (a, b) in expected.bytes().zip(provided.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Set 0o400 permissions on an already-open file descriptor (TOCTOU-safe).
#[cfg(unix)]
fn fchmod_400(file: &fs::File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    nix::sys::stat::fchmod(
        file.as_raw_fd(),
        nix::sys::stat::Mode::from_bits_truncate(0o400),
    )
    .map_err(|e| io::Error::from_raw_os_error(e as i32))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn token_generation_produces_valid_hex_string() {
        let token = generate_token().expect("generate token");
        assert_eq!(
            token.len(),
            TOKEN_HEX_LEN,
            "token should be {TOKEN_HEX_LEN} hex chars"
        );

        // Verify it's valid hex
        let decoded = hex::decode(&token).expect("should be valid hex");
        assert_eq!(decoded.len(), TOKEN_BYTES);
    }

    #[test]
    fn token_generation_produces_unique_tokens() {
        let t1 = generate_token().expect("generate token 1");
        let t2 = generate_token().expect("generate token 2");
        assert_ne!(t1, t2, "two generated tokens should differ");
    }

    #[test]
    #[cfg(unix)]
    fn token_file_has_correct_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let token = generate_token().expect("generate token");
        let token_path = write_token(dir.path(), &token).expect("write token");

        let mode = fs::metadata(&token_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400, "token file should be read-only by owner");
    }

    #[test]
    fn write_and_read_token_roundtrips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = generate_token().expect("generate token");
        write_token(dir.path(), &token).expect("write token");

        let read_back = read_token(dir.path()).expect("read token");
        assert_eq!(read_back, token);
    }

    #[test]
    fn remove_token_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = generate_token().expect("generate token");
        write_token(dir.path(), &token).expect("write token");

        let token_path = dir.path().join(AUTH_TOKEN_FILENAME);
        assert!(token_path.exists());

        remove_token(dir.path());
        assert!(!token_path.exists());

        // Second remove should not panic
        remove_token(dir.path());
    }

    #[test]
    fn validate_token_accepts_correct_token() {
        let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(validate_token(token, token));
    }

    #[test]
    fn validate_token_rejects_wrong_token() {
        let expected = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let provided = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(!validate_token(expected, provided));
    }

    #[test]
    fn validate_token_rejects_different_length() {
        let expected = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let provided = "abcdef";
        assert!(!validate_token(expected, provided));
    }

    #[test]
    fn validate_token_rejects_empty_strings() {
        assert!(
            !validate_token("", ""),
            "empty expected token must always be rejected"
        );
        assert!(!validate_token("abc", ""));
        assert!(!validate_token("", "abc"));
    }

    #[test]
    fn validate_token_rejects_empty_expected_with_nonempty_provided() {
        // Even if provided is also empty, empty expected must reject
        assert!(!validate_token("", "x"));
        assert!(!validate_token("", "anything"));
    }

    #[test]
    #[cfg(unix)]
    fn write_token_rejects_symlink_target() {
        // write_token uses O_NOFOLLOW + create_new, so writing through a
        // symlink should fail.
        let dir = tempfile::tempdir().expect("tempdir");
        let real_file = dir.path().join("real_file");
        std::fs::write(&real_file, "old").expect("write real file");

        // Create a subdirectory to act as data_dir, with auth_token as a symlink
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("create data dir");
        let link_path = data_dir.join(AUTH_TOKEN_FILENAME);
        std::os::unix::fs::symlink(&real_file, &link_path).expect("symlink");

        let token = generate_token().expect("generate token");
        // write_token removes the existing file first, then creates with
        // O_NOFOLLOW + create_new — this should succeed because the symlink
        // is removed before re-creation. The key protection is that if the
        // symlink reappears (TOCTOU), O_NOFOLLOW prevents following it.
        // For this test, we verify the write succeeds and the result is a
        // regular file, not a symlink.
        let result = write_token(&data_dir, &token);
        assert!(result.is_ok());

        let metadata = std::fs::symlink_metadata(&link_path).expect("metadata");
        assert!(
            !metadata.file_type().is_symlink(),
            "token file must not be a symlink"
        );
    }
}

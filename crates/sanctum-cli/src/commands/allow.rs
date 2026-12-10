//! `sanctum allow` — Manage scoped, time-boxed policy exceptions (`[[exceptions]]`).
//!
//! Exceptions are written to the user's global `~/.sanctum/config.toml` so
//! developers can grant surgical, auditable, auto-expiring bypasses without
//! weakening global protections or disabling Sanctum.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sanctum_types::config::{SanctumConfig, ScopedException};
use sanctum_types::errors::CliError;
use sanctum_types::ipc::IpcCommand;
use sanctum_types::paths::WellKnownPaths;
use time::{Duration, OffsetDateTime};
use toml_edit::{ArrayOfTables, DocumentMut, Item};

use crate::{ipc_client, AllowAction};

/// Run the allow subcommand.
pub fn run(action: &AllowAction) -> Result<(), CliError> {
    let paths = WellKnownPaths::require().map_err(CliError::InvalidArgs)?;
    let config_path = paths.global_config_path();

    match action {
        AllowAction::Add {
            rule,
            package,
            path,
            tool,
            repo,
            ttl,
            reason,
        } => cmd_add(
            &config_path,
            rule.as_deref(),
            package.as_deref(),
            path.as_deref(),
            tool.as_deref(),
            repo.as_deref(),
            ttl.as_deref(),
            reason,
        ),
        AllowAction::List { all } => cmd_list(&config_path, *all),
        AllowAction::Revoke { id } => cmd_revoke(&config_path, id),
    }
}

/// Parse a human duration string such as `30m`, `2h`, `7d`, or `90s`.
fn parse_ttl(raw: &str) -> Result<Duration, CliError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(CliError::InvalidArgs(format!(
            "invalid TTL '{raw}' (expected e.g. 30m, 2h, 7d)"
        )));
    }
    let unit_start = trimmed.char_indices().next_back().map_or(0, |(i, _)| i);
    let (num_str, unit) = trimmed.split_at(unit_start);
    let value: i64 = num_str.parse().map_err(|_| {
        CliError::InvalidArgs(format!("invalid TTL '{raw}' (expected e.g. 30m, 2h, 7d)"))
    })?;
    if value <= 0 {
        return Err(CliError::InvalidArgs("TTL must be positive".to_string()));
    }
    let seconds_per_unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => {
            return Err(CliError::InvalidArgs(format!(
                "unsupported TTL unit '{unit}' in '{raw}' (use s, m, h, or d)"
            )))
        }
    };
    value
        .checked_mul(seconds_per_unit)
        .map(Duration::seconds)
        .ok_or_else(|| CliError::InvalidArgs(format!("TTL too large: {raw}")))
}

fn io_context<'a>(
    operation: &'static str,
    path: &'a Path,
) -> impl FnOnce(io::Error) -> io::Error + 'a {
    move |error| {
        io::Error::new(
            error.kind(),
            format!("{operation} {}: {error}", path.display()),
        )
    }
}

fn read_regular_text(path: &Path) -> Result<String, CliError> {
    let file = match sanctum_types::fs_safety::open_regular_file(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(io_context("open config", path)(e).into()),
    };
    let limit = sanctum_types::policy_loader::MAX_CONFIG_SIZE;
    let mut text = String::new();
    file.take(limit + 1)
        .read_to_string(&mut text)
        .map_err(io_context("read config", path))?;
    if text.len() as u64 > limit {
        return Err(CliError::InvalidArgs(
            "configuration exceeds size limit".into(),
        ));
    }
    Ok(text)
}

fn parse_global_config(text: &str) -> Result<SanctumConfig, CliError> {
    toml::from_str(text)
        .map_err(|e| CliError::InvalidArgs(format!("invalid global configuration: {e}")))
}

fn load_global_config(path: &Path) -> Result<SanctumConfig, CliError> {
    let target = match resolve_config_entry(path) {
        Ok(resolved) => resolved,
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && matches!(path.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound) =>
        {
            return parse_global_config("")
        }
        Err(e) => return Err(e.into()),
    };
    parse_global_config(&read_regular_text(&target)?)
}

fn prepare_config_dir(parent: &Path) -> io::Result<()> {
    #[cfg(windows)]
    if parent.try_exists()? {
        // Serialize inheritable DACL updates under the file lock. Check the
        // existing directory before resolving or opening anything below it.
        sanctum_types::fs_safety::reject_reparse_point(parent)?;
        if !parent.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "expected config directory",
            ));
        }
        return Ok(());
    }
    if let Some(grandparent) = parent.parent() {
        fs::create_dir_all(grandparent)?;
    }
    sanctum_types::fs_safety::ensure_secure_dir(parent)
}

/// A replaced file handle on NTFS can report a name in the volume's deletion
/// directory. Identify the config by its parent directory and entry name.
fn config_entry_path(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "config path has no file name")
    })?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory =
        fs::canonicalize(parent).map_err(io_context("resolve config directory", parent))?;
    Ok(directory.join(name))
}

fn lock_config_entry(entry: &Path) -> io::Result<fs::File> {
    let lock_path = entry.with_added_extension("lock");
    let lock = sanctum_types::fs_safety::open_lock_file(&lock_path)
        .map_err(io_context("open config lock", &lock_path))?;
    lock.lock()
        .map_err(io_context("acquire config lock", &lock_path))?;
    Ok(lock)
}

/// Follow actual links one hop at a time without opening the final file to
/// retrieve its name. Intermediate link directories may be read-only.
fn resolve_config_entry(path: &Path) -> io::Result<PathBuf> {
    const MAX_SYMLINKS: usize = 63;
    let mut next = path.to_owned();
    for depth in 0..=MAX_SYMLINKS {
        let entry = config_entry_path(&next)?;
        match entry.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let dest = entry
                    .read_link()
                    .map_err(io_context("read config link", &entry))?;
                next = entry.with_file_name(dest);
                continue;
            }
            Ok(metadata) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("unsupported config reparse point: {}", entry.display()),
                        ));
                    }
                }
                if !metadata.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("expected a regular config file at {}", entry.display()),
                    ));
                }
            }
            Err(e) if depth == 0 && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_context("inspect config", &entry)(e)),
        }
        return Ok(entry);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "too many config symlinks while resolving {}",
            path.display()
        ),
    ))
}

/// Keep a stable sibling lock across the complete read, edit and atomic replacement.
fn edit_exceptions<T>(
    path: &Path,
    edit: impl FnOnce(&mut Item, &[ScopedException]) -> Result<T, CliError>,
) -> Result<T, CliError> {
    let parent = path
        .parent()
        .ok_or_else(|| CliError::InvalidArgs("config path has no parent".into()))?;
    prepare_config_dir(parent).map_err(io_context("prepare config directory", parent))?;
    let target = resolve_config_entry(path)?;
    let lock = lock_config_entry(&target)?;
    #[cfg(windows)]
    sanctum_types::fs_safety::ensure_secure_dir(parent)
        .map_err(io_context("secure config directory", parent))?;
    // Open without following links and check the opened file's type while
    // holding the lock, even when another process replaced the directory entry.
    let text = read_regular_text(&target)?;
    let config = parse_global_config(&text)?;
    let mut document: DocumentMut = text
        .parse()
        .map_err(|e| CliError::InvalidArgs(format!("invalid TOML: {e}")))?;
    let exceptions = document
        .as_table_mut()
        .entry("exceptions")
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
    let result = edit(exceptions, &config.exceptions)?;
    let rendered = document.to_string();
    if rendered.len() as u64 > sanctum_types::policy_loader::MAX_CONFIG_SIZE {
        return Err(CliError::InvalidArgs(
            "updated configuration exceeds size limit".into(),
        ));
    }
    let errors = parse_global_config(&rendered)?.validate_semantics();
    if !errors.is_empty() {
        return Err(CliError::InvalidArgs(errors.join("; ")));
    }

    let target_dir = target
        .parent()
        .ok_or_else(|| CliError::InvalidArgs("config target has no parent".into()))?;
    let mut file = tempfile::Builder::new()
        .make_in(target_dir, sanctum_types::fs_safety::safe_create_exclusive)
        .map_err(io_context("create replacement config in", target_dir))?;
    file.write_all(rendered.as_bytes())
        .map_err(io_context("write replacement config", file.path()))?;
    file.as_file()
        .sync_all()
        .map_err(io_context("sync replacement config", file.path()))?;
    // Rust's Windows rename supports replacing a file held by a share-delete
    // reader. tempfile's persist uses only the older MoveFileExW operation.
    fs::rename(file.path(), &target).map_err(io_context("replace config", &target))?;
    file.disable_cleanup(true);
    drop(file);
    #[cfg(unix)]
    fs::File::open(target_dir)?.sync_all()?;
    drop(lock);
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn cmd_add(
    config_path: &Path,
    rule: Option<&str>,
    package: Option<&str>,
    path_glob: Option<&str>,
    tool: Option<&str>,
    repo: Option<&str>,
    ttl: Option<&str>,
    reason: &str,
) -> Result<(), CliError> {
    if rule.is_none() && package.is_none() && path_glob.is_none() && tool.is_none() {
        return Err(CliError::InvalidArgs(
            "specify at least one scope: --rule, --package, --path, or --tool".to_string(),
        ));
    }
    if reason.trim().is_empty() {
        return Err(CliError::InvalidArgs(
            "--reason must not be empty".to_string(),
        ));
    }

    let expires = if let Some(ttl_str) = ttl {
        let dur = parse_ttl(ttl_str)?;
        let expiry = OffsetDateTime::now_utc()
            .checked_add(dur)
            .ok_or_else(|| CliError::InvalidArgs(format!("TTL too large: {ttl_str}")))?;
        Some(sanctum_types::threat::timestamp_utc(expiry))
    } else {
        None
    };

    let id = edit_exceptions(config_path, |entries, current| {
        let id = loop {
            let random = sanctum_types::auth::generate_token()?;
            let candidate = format!("exc-{}", &random[..32]);
            if !current.iter().any(|entry| entry.id == candidate) {
                break candidate;
            }
        };
        let exception = ScopedException {
            id: id.clone(),
            rule_id: rule.map(str::to_owned),
            package: package.map(str::to_owned),
            path: path_glob.map(str::to_owned),
            tool: tool.map(str::to_owned),
            repo: repo.map(str::to_owned),
            expires_at: expires.clone(),
            reason: reason.trim().to_owned(),
        };
        let table = toml_edit::ser::to_document(&exception)
            .map_err(|e| CliError::CommandFailed(format!("failed to serialize exception: {e}")))?
            .into_table();
        if let Some(array) = entries.as_array_of_tables_mut() {
            array.push(table);
        } else if let Some(array) = entries.as_array_mut() {
            array.push(table.into_inline_table());
        } else {
            return Err(CliError::InvalidArgs(
                "exceptions must be an array of tables".into(),
            ));
        }
        Ok(id)
    })?;

    // Best-effort hot reload of daemon
    let _ = ipc_client::send_command(&IpcCommand::ReloadConfig);

    #[allow(clippy::print_stdout)]
    {
        println!("Added scoped exception {id}");
        if let Some(exp) = expires {
            println!("  Expires: {exp}");
        } else {
            println!("  Expires: never (manual revoke required)");
        }
        println!("  Reason:  {reason}");
        println!("  Config:  {}", config_path.display());
    }
    Ok(())
}

fn cmd_list(config_path: &Path, include_expired: bool) -> Result<(), CliError> {
    let config = load_global_config(config_path)?;
    let now = OffsetDateTime::now_utc();

    let mut shown = 0usize;
    #[allow(clippy::print_stdout)]
    {
        for (idx, exc) in config.exceptions.iter().enumerate() {
            let expired = exc
                .expires_at
                .as_deref()
                .and_then(|s| {
                    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                        .ok()
                })
                .is_some_and(|dt| dt <= now);

            if expired && !include_expired {
                continue;
            }
            shown += 1;
            let id_display = if exc.id.is_empty() {
                format!("#{}", idx + 1)
            } else {
                exc.id.clone()
            };
            let status = if expired { "EXPIRED" } else { "ACTIVE" };
            let mut scopes = Vec::new();
            if let Some(ref r) = exc.rule_id {
                scopes.push(format!("rule={r}"));
            }
            if let Some(ref p) = exc.package {
                scopes.push(format!("package={p}"));
            }
            if let Some(ref p) = exc.path {
                scopes.push(format!("path={p}"));
            }
            if let Some(ref t) = exc.tool {
                scopes.push(format!("tool={t}"));
            }
            if let Some(ref repo) = exc.repo {
                scopes.push(format!("repo={repo}"));
            }
            println!(
                "  [{status}] {id_display}  ({})  expires={}  reason=\"{}\"",
                scopes.join(", "),
                exc.expires_at.as_deref().unwrap_or("never"),
                exc.reason
            );
        }

        if shown == 0 {
            println!("No active scoped exceptions.");
        }
    }
    Ok(())
}

fn cmd_revoke(config_path: &Path, target: &str) -> Result<(), CliError> {
    let removed = edit_exceptions(config_path, |entries, current| {
        let indices: Vec<usize> = if let Some(raw) = target.strip_prefix('#') {
            let idx = raw.parse::<usize>().map_err(|_| {
                CliError::InvalidArgs(format!("invalid exception index '{target}'"))
            })?;
            if idx == 0 || idx > current.len() {
                return Err(CliError::InvalidArgs(format!(
                    "exception index {target} out of range"
                )));
            }
            vec![idx - 1]
        } else {
            current
                .iter()
                .enumerate()
                .filter_map(|(i, exc)| (exc.id == target).then_some(i))
                .collect()
        };
        if indices.is_empty() {
            return Err(CliError::InvalidArgs(format!(
                "no exception matching '{target}' found"
            )));
        }
        for &idx in indices.iter().rev() {
            if let Some(array) = entries.as_array_of_tables_mut() {
                array.remove(idx);
            } else if let Some(array) = entries.as_array_mut() {
                array.remove(idx);
            } else {
                return Err(CliError::InvalidArgs(
                    "exceptions must be an array of tables".into(),
                ));
            }
        }
        Ok(indices.len())
    })?;
    let _ = ipc_client::send_command(&IpcCommand::ReloadConfig);

    #[allow(clippy::print_stdout)]
    {
        println!("Revoked {removed} scoped exception(s).");
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_ttl_supports_units() {
        assert_eq!(parse_ttl("30m").expect("30m"), Duration::minutes(30));
        assert_eq!(parse_ttl("2h").expect("2h"), Duration::hours(2));
        assert_eq!(parse_ttl("7d").expect("7d"), Duration::days(7));
        assert!(parse_ttl("0h").is_err());
        assert!(parse_ttl("-5m").is_err());
        assert!(parse_ttl("abc").is_err());
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn refuses_linked_config_directory_before_creating_lock() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        fs::create_dir(&target).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_dir(&target, &link) {
            // Creating symlinks requires Developer Mode or a privilege.
            assert_eq!(
                e.raw_os_error(),
                Some(1314),
                "creating directory symlink: {e}"
            );
            return;
        }
        let result = edit_exceptions(&link.join("config.toml"), |_, _| Ok(()));
        assert!(result.is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    #[test]
    #[cfg(unix)]
    fn preserves_config_file_symlink_and_uses_targets_lock() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("global.toml");
        let link = dir.path().join("config.toml");
        fs::write(&target, "# managed config\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        edit_exceptions(&link, |_, _| Ok(())).unwrap();
        assert!(link.is_symlink());
        assert!(target.with_added_extension("lock").is_file());
        assert!(!link.with_added_extension("lock").exists());
        assert!(fs::read_to_string(&target)
            .unwrap()
            .starts_with("# managed config"));
    }

    #[test]
    fn config_lock_name_belongs_to_the_directory_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let expected = dir.path().canonicalize().unwrap().join("config.toml");
        assert_eq!(config_entry_path(&path).unwrap(), expected);
        fs::write(&path, "old").unwrap();
        let mut previous = fs::File::open(&path).unwrap();
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, "new").unwrap();
        fs::rename(&replacement, &path).unwrap();
        let entry = resolve_config_entry(&path).unwrap();
        let _guard = lock_config_entry(&entry).unwrap();
        assert_eq!(entry, expected);
        let contender =
            sanctum_types::fs_safety::open_lock_file(&expected.with_added_extension("lock"))
                .unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        let mut old = String::new();
        previous.read_to_string(&mut old).unwrap();
        assert_eq!(old, "old");
        assert_eq!(fs::read_to_string(entry).unwrap(), "new");
    }

    #[cfg(any(unix, windows))]
    fn test_file_symlink(dest: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        std::os::unix::fs::symlink(dest, link).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_file(dest, link) {
            assert_eq!(e.raw_os_error(), Some(1314), "creating file symlink: {e}");
            return false;
        }
        true
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn relative_config_links_converge_on_the_final_sibling_lock() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let target = root.join("managed.toml");
        let alias = root.join("config.toml");
        fs::write(&target, "# policy\n").unwrap();
        fs::create_dir(root.join("links")).unwrap();
        if !test_file_symlink(Path::new("links/second.toml"), &alias) {
            return;
        }
        assert!(test_file_symlink(
            Path::new("../managed.toml"),
            &root.join("links/second.toml")
        ));
        assert_eq!(config_entry_path(&alias).unwrap(), alias);
        let entry = resolve_config_entry(&alias).unwrap();
        let guard = lock_config_entry(&entry).unwrap();
        assert_eq!(entry, target);
        let contender =
            sanctum_types::fs_safety::open_lock_file(&target.with_added_extension("lock")).unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(guard);
        cmd_add(
            &alias,
            Some("review"),
            None,
            None,
            None,
            None,
            None,
            "reviewed",
        )
        .unwrap();
        assert!(alias.is_symlink());
        assert!(!alias.with_added_extension("lock").exists());
        assert!(!root.join("links/second.toml.lock").exists());
        assert_eq!(load_global_config(&target).unwrap().exceptions.len(), 1);
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn missing_config_is_empty_but_dangling_and_cyclic_links_fail() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.toml");
        let second = dir.path().join("second.toml");
        assert!(load_global_config(&first).unwrap().exceptions.is_empty());
        if !test_file_symlink(Path::new("second.toml"), &first) {
            return;
        }
        assert!(load_global_config(&first).is_err());
        assert!(edit_exceptions(&first, |_, _| Ok(())).is_err());
        assert!(!second.exists());
        assert!(test_file_symlink(Path::new("first.toml"), &second));
        assert!(load_global_config(&first).is_err());
        assert!(edit_exceptions(&first, |_, _| Ok(())).is_err());
    }

    #[test]
    fn edit_replaces_config_while_a_reader_holds_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# workstation config\n";
        fs::write(&path, original).unwrap();
        // Ordinary Rust file opens on Windows permit delete sharing.
        let mut reader = fs::File::open(&path).unwrap();
        cmd_add(
            &path,
            Some("review"),
            None,
            None,
            None,
            None,
            None,
            "reviewed",
        )
        .expect("atomically replace the config with a reader still open");
        let mut old_contents = String::new();
        reader.read_to_string(&mut old_contents).unwrap();
        assert_eq!(old_contents, original);
        let new_config = load_global_config(&path).unwrap();
        assert_eq!(new_config.exceptions.len(), 1);
        assert_eq!(new_config.exceptions[0].reason, "reviewed");
    }

    #[test]
    fn add_list_and_revoke_exception_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");

        cmd_add(
            &cfg_path,
            Some("ask-before-force-push"),
            None,
            None,
            None,
            None,
            Some("2h"),
            "release hotfix",
        )
        .expect("add");

        let loaded = load_global_config(&cfg_path).expect("load");
        assert_eq!(loaded.exceptions.len(), 1);
        let id = loaded.exceptions[0].id.clone();
        assert!(loaded.exceptions[0].expires_at.is_some());

        cmd_list(&cfg_path, false).expect("list");
        cmd_revoke(&cfg_path, &id).expect("revoke");

        let reloaded = load_global_config(&cfg_path).expect("reload");
        assert!(reloaded.exceptions.is_empty());
    }
}

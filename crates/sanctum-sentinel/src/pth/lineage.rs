//! Process lineage tracing via `/proc` (Linux) or `sysctl` (macOS).
//!
//! Traces the parent process chain to determine whether a file modification
//! originated from a legitimate package manager (pip, poetry, uv, etc.)
//! or from a suspicious source (e.g., Python startup executing `.pth` code).

use sanctum_types::errors::SentinelError;

/// Known package manager process names (Python and JS ecosystems).
///
/// NOTE: `"node"` is intentionally excluded — arbitrary Node.js scripts are
/// general-purpose runtimes, not package managers.
const KNOWN_PACKAGE_MANAGERS: &[&str] = &[
    "pip",
    "pip3",
    "poetry",
    "uv",
    "conda",
    "pdm",
    "pipx",
    "pipenv",
    "pip-compile",
    "pip-sync",
    "mamba",
    "micromamba",
    "hatch",
    "flit",
    // npm ecosystem managers
    "npm",
    "yarn",
    "pnpm",
    "bun",
];

/// Normalise a process or binary name for package-manager comparison:
/// lowercases ASCII and strips a trailing `.exe` suffix (Windows).
fn normalize_pm_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Check if a process name is a known package manager (case-insensitive,
/// stripping any trailing `.exe` suffix for Windows).
#[must_use]
pub fn is_known_package_manager(name: &str) -> bool {
    let normalized = normalize_pm_name(name);
    KNOWN_PACKAGE_MANAGERS.contains(&normalized.as_str())
}

/// Directories that must never be trusted as legitimate package manager install
/// paths (temp / world-writable / download locations).
const UNTRUSTED_EXE_DIR_PATTERNS: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
    "/private/var/tmp/",
    "/dev/shm/",
    "/var/folders/",
    "/windows/temp/",
    "/appdata/local/temp/",
    "/downloads/",
];

/// Verify that `p` is genuinely a known package manager by checking BOTH its
/// process name AND a strict executable path match in a standard, non-temp
/// bin directory. Fails closed when `exe` is `None`.
fn is_verified_package_manager(p: &ProcessInfo) -> bool {
    if !is_known_package_manager(&p.name) {
        return false;
    }

    let Some(ref exe_path) = p.exe else {
        tracing::warn!(
            pid = p.pid,
            name = %p.name,
            "process name matches package manager but exe path is missing — refusing to trust"
        );
        return false;
    };

    let exe_raw = exe_path.to_string_lossy();
    // Normalise separators so Windows paths are handled consistently even in cross-platform tests.
    let normalized_path = exe_raw.replace('\\', "/");
    let lower_path = normalized_path.to_ascii_lowercase();

    // Require an absolute path (Unix `/...` or Windows `X:/...`)
    let is_abs = normalized_path.starts_with('/')
        || (normalized_path.len() >= 3
            && normalized_path.as_bytes()[0].is_ascii_alphabetic()
            && normalized_path.as_bytes()[1] == b':'
            && normalized_path.as_bytes()[2] == b'/');
    if !is_abs {
        return false;
    }

    // Reject path traversal segments
    if lower_path.split('/').any(|seg| seg == "..") {
        return false;
    }

    // Extract basename and compare strictly against process name (without .exe)
    let Some(file_name) = normalized_path.rsplit('/').next().filter(|s| !s.is_empty()) else {
        return false;
    };
    let expected_name = normalize_pm_name(&p.name);
    let actual_exe_name = normalize_pm_name(file_name);
    if actual_exe_name != expected_name {
        tracing::warn!(
            pid = p.pid,
            name = %p.name,
            exe = %exe_raw,
            "process name matches package manager but exe filename does not — refusing to trust"
        );
        return false;
    }

    // Reject temp / world-writable / downloads locations
    if UNTRUSTED_EXE_DIR_PATTERNS
        .iter()
        .any(|pat| lower_path.contains(pat))
    {
        tracing::warn!(
            pid = p.pid,
            name = %p.name,
            exe = %exe_raw,
            "package manager exe resides in untrusted/temp directory — refusing to trust"
        );
        return false;
    }

    // Require a standard bin/scripts parent directory or known system/toolchain root
    let segments: Vec<&str> = lower_path.split('/').filter(|s| !s.is_empty()).collect();
    let parent_dir = segments
        .len()
        .checked_sub(2)
        .and_then(|idx| segments.get(idx))
        .copied();
    let in_standard_bin_dir = matches!(
        parent_dir,
        Some("bin" | "sbin" | "scripts" | "libexec" | "shims")
    );
    let in_standard_root = lower_path.starts_with("/usr/")
        || lower_path.starts_with("/bin/")
        || lower_path.starts_with("/sbin/")
        || lower_path.starts_with("/opt/")
        || lower_path.starts_with("/nix/store/")
        || lower_path.starts_with("/library/frameworks/python.framework/")
        || lower_path.starts_with("c:/program files/")
        || lower_path.starts_with("c:/program files (x86)/")
        || lower_path.starts_with("c:/python")
        || lower_path.contains("/appdata/local/programs/python")
        || lower_path.contains("/appdata/roaming/npm/");

    if !in_standard_bin_dir && !in_standard_root {
        tracing::warn!(
            pid = p.pid,
            name = %p.name,
            exe = %exe_raw,
            "package manager exe is outside standard bin paths — refusing to trust"
        );
        return false;
    }

    true
}

/// Assessment of a process lineage for `.pth` file creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageAssessment {
    /// Root ancestor is a known package manager — expected behaviour.
    LegitimatePackageManager,
    /// Python interpreter creating `.pth` during startup — suspicious.
    SuspiciousPythonStartup,
    /// Unknown process creating `.pth` — needs investigation.
    UnknownCreator,
    /// Could not determine lineage (process already exited, etc.).
    Undetermined,
}

/// A single process in the lineage chain.
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    /// Process ID.
    pub pid: u32,
    /// Process name (from /proc/<pid>/comm or equivalent).
    pub name: String,
    /// Executable path (from /proc/<pid>/exe or equivalent).
    pub exe: Option<std::path::PathBuf>,
    /// Parent PID.
    pub ppid: Option<u32>,
}

/// A complete process lineage from a given PID to init/root.
#[derive(Debug, Clone)]
pub struct ProcessLineage {
    /// The process chain, from the target process to the root ancestor.
    chain: Vec<ProcessInfo>,
}

impl ProcessLineage {
    /// Trace the process lineage for a given PID.
    ///
    /// Uses the provided `ProcSource` to read process information,
    /// allowing for testing with mock data.
    ///
    /// # Errors
    ///
    /// Returns `SentinelError::ProcessNotFound` if the PID doesn't exist.
    /// Terminates after 64 levels of depth to prevent infinite loops.
    #[allow(clippy::similar_names)]
    pub fn trace(pid: u32, source: &dyn ProcSource) -> Result<Self, SentinelError> {
        let mut chain = Vec::new();
        let mut current_pid = pid;
        let mut visited = std::collections::HashSet::new();
        let max_depth = 64;

        for _ in 0..max_depth {
            if visited.contains(&current_pid) {
                // Circular reference detected — stop traversal
                break;
            }
            visited.insert(current_pid);

            let Some(info) = source.get_process_info(current_pid) else {
                if chain.is_empty() {
                    return Err(SentinelError::ProcessNotFound { pid: current_pid });
                }
                // An ancestor process exited or is inaccessible (e.g., EPERM on
                // PID 1 `launchd` for non-root macOS users). Return the partial
                // lineage chain collected so far rather than failing the trace.
                tracing::debug!(
                    pid = current_pid,
                    collected = chain.len(),
                    "stopping lineage traversal at inaccessible or exited ancestor"
                );
                break;
            };

            let parent_pid = info.ppid;
            chain.push(info);

            match parent_pid {
                Some(parent) if parent != 0 && parent != current_pid => {
                    current_pid = parent;
                }
                _ => break,
            }
        }

        if chain.is_empty() {
            return Err(SentinelError::ProcessNotFound { pid });
        }

        Ok(Self { chain })
    }

    /// Check if any ancestor has the given name.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn has_ancestor_named(&self, name: &str) -> bool {
        self.chain.iter().any(|p| p.name == name)
    }

    /// Check if any process in the lineage chain is a verified known package
    /// manager (name AND executable path validated).
    ///
    /// This is used by the npm lockfile change detector to determine if a
    /// lockfile modification was initiated by a legitimate package manager.
    #[must_use]
    pub fn has_known_package_manager(&self) -> bool {
        self.chain.iter().any(is_verified_package_manager)
    }

    /// Get the root ancestor (furthest from the target process).
    ///
    /// Returns `None` if the chain is empty (which should not happen
    /// with a validly-constructed `ProcessLineage`, but is safe against
    /// future changes).
    #[must_use]
    pub fn root_ancestor(&self) -> Option<&ProcessInfo> {
        self.chain.last()
    }

    /// Depth of the process chain.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn depth(&self) -> usize {
        self.chain.len()
    }

    /// Assess whether this lineage is legitimate for `.pth` creation.
    ///
    /// Requires any package manager ancestor to pass strict executable path
    /// verification (`is_verified_package_manager`). Missing or suspicious
    /// `exe` paths fail closed rather than being trusted.
    #[must_use]
    pub fn assess_pth_creation(&self) -> LineageAssessment {
        if self.chain.iter().any(is_verified_package_manager) {
            return LineageAssessment::LegitimatePackageManager;
        }

        // Check for Python startup context (Python creating .pth = suspicious)
        if let Some(creator) = self.chain.first() {
            if creator.name.starts_with("python") {
                // Python itself is creating the .pth — might be a .pth chain reaction
                return LineageAssessment::SuspiciousPythonStartup;
            }
        }

        LineageAssessment::UnknownCreator
    }
}

/// Trait for reading process information, enabling test mocking.
pub trait ProcSource {
    /// Get information about a process by PID.
    fn get_process_info(&self, pid: u32) -> Option<ProcessInfo>;
}

/// Mock `/proc` filesystem for testing.
#[cfg(test)]
#[derive(Default)]
pub struct MockProcFs {
    processes: std::collections::HashMap<u32, ProcessInfo>,
}

#[cfg(test)]
impl MockProcFs {
    /// Create a new empty mock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a process to the mock.
    #[must_use]
    #[allow(clippy::similar_names)]
    pub fn process(mut self, pid: u32, name: &str, ppid: Option<u32>) -> Self {
        self.processes.insert(
            pid,
            ProcessInfo {
                pid,
                name: name.to_string(),
                exe: None,
                ppid,
            },
        );
        self
    }

    /// Add a process with an explicit exe path to the mock.
    #[must_use]
    #[allow(clippy::similar_names)]
    pub fn process_with_exe(mut self, pid: u32, name: &str, ppid: Option<u32>, exe: &str) -> Self {
        self.processes.insert(
            pid,
            ProcessInfo {
                pid,
                name: name.to_string(),
                exe: Some(std::path::PathBuf::from(exe)),
                ppid,
            },
        );
        self
    }
}

#[cfg(test)]
impl ProcSource for MockProcFs {
    fn get_process_info(&self, pid: u32) -> Option<ProcessInfo> {
        self.processes.get(&pid).cloned()
    }
}

/// Real process information reader using platform-specific APIs.
///
/// On Linux, reads from `/proc/<pid>/status` and `/proc/<pid>/exe`.
/// On macOS, uses `sysctl` via the `nix` crate to query process info.
pub struct SystemProcSource;

impl ProcSource for SystemProcSource {
    fn get_process_info(&self, pid: u32) -> Option<ProcessInfo> {
        platform_get_process_info(pid)
    }
}

#[cfg(target_os = "linux")]
fn platform_get_process_info(pid: u32) -> Option<ProcessInfo> {
    use std::fs;
    use std::path::PathBuf;

    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if !proc_dir.exists() {
        return None;
    }

    // Read process name from /proc/<pid>/comm
    let name = fs::read_to_string(proc_dir.join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    if name.is_empty() {
        return None;
    }

    // Read PPID from /proc/<pid>/status
    let parent_pid = fs::read_to_string(proc_dir.join("status"))
        .ok()
        .and_then(|content| {
            for line in content.lines() {
                if let Some(val) = line.strip_prefix("PPid:") {
                    return val.trim().parse::<u32>().ok();
                }
            }
            None
        });

    // Read exe path from /proc/<pid>/exe symlink
    let exe = fs::read_link(proc_dir.join("exe")).ok();

    Some(ProcessInfo {
        pid,
        name,
        exe,
        ppid: parent_pid,
    })
}

#[cfg(target_os = "macos")]
fn platform_get_process_info(pid: u32) -> Option<ProcessInfo> {
    use std::path::PathBuf;

    // First check if the process exists via kill(pid, 0).
    // Note: EPERM means the process DOES exist (owned by another user, e.g.
    // root's PID 1 `launchd`); only ESRCH means the PID does not exist.
    let raw_pid = i32::try_from(pid).ok()?;
    let nix_pid = nix::unistd::Pid::from_raw(raw_pid);
    if matches!(
        nix::sys::signal::kill(nix_pid, None),
        Err(nix::errno::Errno::ESRCH)
    ) {
        return None;
    }

    // NOTE: These `ps` calls use `std::process::Command::output()` which blocks
    // without a timeout. This is acceptable because:
    //   1. `ps` queries local kernel state and completes in <10ms.
    //   2. Lineage traversal is depth-limited to 64 iterations (see `trace()`).
    //   3. The caller runs in `spawn_blocking` or a bounded async context.
    // If `ps` were to hang (kernel bug, system under extreme load), the worst
    // case is a stalled lineage trace — the daemon's main event loop is not blocked.

    // Use two separate ps calls for reliable parsing:
    // 1. Get the process command (may contain spaces)
    let comm_output = std::process::Command::new("ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output()
        .ok()?;

    // 2. Get the parent PID
    let ppid_output = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .ok()?;

    if !comm_output.status.success() || !ppid_output.status.success() {
        return None;
    }

    let comm_full = String::from_utf8_lossy(&comm_output.stdout)
        .trim()
        .to_string();
    let ppid_str = String::from_utf8_lossy(&ppid_output.stdout)
        .trim()
        .to_string();

    if comm_full.is_empty() {
        return None;
    }

    // Extract just the binary name from a full path (e.g., /usr/bin/python3 -> python3)
    let name = comm_full
        .rsplit('/')
        .next()
        .unwrap_or(&comm_full)
        .to_string();

    let parent_pid = ppid_str.parse::<u32>().ok();

    // Try to get the executable path
    let exe = if comm_full.starts_with('/') {
        Some(PathBuf::from(&comm_full))
    } else {
        None
    };

    Some(ProcessInfo {
        pid,
        name,
        exe,
        ppid: parent_pid,
    })
}

#[cfg(target_os = "windows")]
fn platform_get_process_info(pid: u32) -> Option<ProcessInfo> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Short TTL for the Windows process table snapshot so a single lineage
    /// walk reuses one `PowerShell` invocation without caching stale PIDs forever.
    const SNAPSHOT_TTL: Duration = Duration::from_secs(2);
    static PROCESS_CACHE: Mutex<Option<(Instant, HashMap<u32, ProcessInfo>)>> = Mutex::new(None);

    let mut guard = PROCESS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let needs_refresh = guard
        .as_ref()
        .is_none_or(|(fetched_at, _)| fetched_at.elapsed() >= SNAPSHOT_TTL);
    if needs_refresh {
        let fresh = load_windows_process_table();
        *guard = Some((Instant::now(), fresh));
    }
    guard
        .as_ref()
        .and_then(|(_, table)| table.get(&pid).cloned())
}

#[cfg(target_os = "windows")]
fn load_windows_process_table() -> std::collections::HashMap<u32, ProcessInfo> {
    let script = "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,ParentProcessId | ConvertTo-Json -Compress";
    run_powershell_json(script, std::time::Duration::from_secs(10))
        .map(|output| parse_windows_process_table_json(&output))
        .unwrap_or_default()
}

#[cfg(target_os = "windows")]
fn run_powershell_json(script: &str, timeout: std::time::Duration) -> Option<String> {
    use std::io::Read;

    /// Cap stdout reads at 16 MiB to guard against runaway output.
    const MAX_STDOUT_BYTES: u64 = 16 * 1024 * 1024;

    let mut child = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;

    // Drain stdout concurrently on a helper thread so the child cannot deadlock
    // on a full OS pipe buffer while we wait with a timeout.
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(MAX_STDOUT_BYTES).read_to_end(&mut buf);
        buf
    });

    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let bytes = reader.join().ok()?;
                if status.success() {
                    return String::from_utf8(bytes).ok();
                }
                return None;
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[cfg(test)]
fn parse_windows_process_json(json: &str) -> Option<ProcessInfo> {
    let value: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    if value.is_null() {
        return None;
    }
    let obj = value
        .as_array()
        .and_then(|arr| arr.first())
        .unwrap_or(&value);
    let pid = obj
        .get("ProcessId")?
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())?;
    let name = obj.get("Name")?.as_str()?.to_owned();
    let exe = obj
        .get("ExecutablePath")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let parent_pid = obj
        .get("ParentProcessId")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    Some(ProcessInfo {
        pid,
        name,
        exe,
        ppid: parent_pid,
    })
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_process_table_json(json: &str) -> std::collections::HashMap<u32, ProcessInfo> {
    let value: serde_json::Value = match serde_json::from_str::<serde_json::Value>(json.trim()) {
        Ok(value) if !value.is_null() => value,
        _ => return std::collections::HashMap::new(),
    };

    let mut table = std::collections::HashMap::new();
    match value {
        serde_json::Value::Array(values) => {
            for value in values {
                if let Some(info) = parse_windows_process_json_value(&value) {
                    table.insert(info.pid, info);
                }
            }
        }
        other => {
            if let Some(info) = parse_windows_process_json_value(&other) {
                table.insert(info.pid, info);
            }
        }
    }
    table
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_process_json_value(value: &serde_json::Value) -> Option<ProcessInfo> {
    if value.is_null() {
        return None;
    }
    let obj = value.as_object()?;
    let pid = obj
        .get("ProcessId")?
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())?;
    let name = obj.get("Name")?.as_str()?.to_owned();
    let exe = obj
        .get("ExecutablePath")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let parent_pid = obj
        .get("ParentProcessId")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    Some(ProcessInfo {
        pid,
        name,
        exe,
        ppid: parent_pid,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_get_process_info(pid: u32) -> Option<ProcessInfo> {
    let _ = pid;
    None
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn lineage_identifies_pip_as_root_ancestor() {
        let mock =
            MockProcFs::new()
                .process(100, "pip", None)
                .process(101, "python3.12", Some(100));

        let lineage = ProcessLineage::trace(101, &mock).expect("lineage should succeed");
        assert!(lineage.has_ancestor_named("pip"));
        let root = lineage.root_ancestor().expect("root should exist");
        assert_eq!(root.name, "pip");
    }

    #[test]
    fn parse_windows_process_json_object() {
        let json = r#"{"ProcessId":123,"Name":"powershell.exe","ExecutablePath":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","ParentProcessId":42}"#;
        let info = parse_windows_process_json(json).expect("parse");
        assert_eq!(info.pid, 123);
        assert_eq!(info.name, "powershell.exe");
        assert_eq!(info.ppid, Some(42));
        assert!(info.exe.is_some());
    }

    #[test]
    fn parse_windows_process_json_array() {
        let json =
            r#"[{"ProcessId":123,"Name":"dotnet.exe","ExecutablePath":null,"ParentProcessId":42}]"#;
        let info = parse_windows_process_json(json).expect("parse");
        assert_eq!(info.pid, 123);
        assert_eq!(info.name, "dotnet.exe");
        assert!(info.exe.is_none());
    }

    #[test]
    fn parse_windows_process_json_null_or_malformed() {
        assert!(parse_windows_process_json("null").is_none());
        assert!(parse_windows_process_json("{bad").is_none());
    }

    #[test]
    fn parse_windows_process_table_json_indexes_by_pid() {
        let json = r#"[
            {"ProcessId":123,"Name":"dotnet.exe","ExecutablePath":null,"ParentProcessId":42},
            {"ProcessId":42,"Name":"powershell.exe","ExecutablePath":"C:\\Windows\\System32\\powershell.exe","ParentProcessId":4}
        ]"#;
        let table = parse_windows_process_table_json(json);
        assert_eq!(table.len(), 2);
        assert_eq!(table.get(&123).expect("pid 123").ppid, Some(42));
        assert_eq!(table.get(&42).expect("pid 42").name, "powershell.exe");
    }

    #[test]
    fn parse_windows_process_table_json_handles_empty_null_and_malformed() {
        assert!(parse_windows_process_table_json("[]").is_empty());
        assert!(parse_windows_process_table_json("null").is_empty());
        assert!(parse_windows_process_table_json("{bad").is_empty());
    }

    #[test]
    fn lineage_identifies_poetry_as_root_ancestor() {
        let mock = MockProcFs::new()
            .process(50, "poetry", None)
            .process(51, "python3", Some(50))
            .process(52, "pip", Some(51));

        let lineage = ProcessLineage::trace(52, &mock).expect("lineage should succeed");
        assert!(lineage.has_ancestor_named("poetry"));
    }

    #[test]
    fn lineage_flags_python_startup_creating_pth() {
        let mock = MockProcFs::new()
            .process(1, "zsh", None)
            .process(100, "python3.12", Some(1));

        let lineage = ProcessLineage::trace(100, &mock).expect("lineage should succeed");
        let assessment = lineage.assess_pth_creation();
        assert_eq!(assessment, LineageAssessment::SuspiciousPythonStartup);
    }

    #[test]
    fn lineage_handles_process_that_already_exited() {
        let mock = MockProcFs::new(); // empty — no processes
        let result = ProcessLineage::trace(99999, &mock);
        assert!(result.is_err());
    }

    #[test]
    fn lineage_handles_circular_parent_references() {
        let mock = MockProcFs::new()
            .process(100, "python3", Some(101))
            .process(101, "python3", Some(100));

        let lineage = ProcessLineage::trace(100, &mock).expect("should not infinite loop");
        assert!(lineage.depth() <= 64);
    }

    #[test]
    fn lineage_known_package_managers() {
        for name in &[
            "pip",
            "pip3",
            "pip.exe",
            "PIP3.EXE",
            "poetry",
            "uv",
            "uv.exe",
            "conda",
            "pdm",
            "pipx",
            "pipenv",
            "pip-compile",
            "pip-sync",
            "mamba",
            "micromamba",
            "hatch",
            "flit",
            // npm ecosystem (node intentionally excluded)
            "npm",
            "npm.exe",
            "yarn",
            "pnpm",
            "bun",
        ] {
            assert!(
                is_known_package_manager(name),
                "{name} should be recognised as a package manager"
            );
        }
        assert!(
            !is_known_package_manager("node"),
            "node must NOT be recognised as a package manager"
        );
        assert!(
            !is_known_package_manager("node.exe"),
            "node.exe must NOT be recognised as a package manager"
        );
    }

    #[test]
    fn has_known_package_manager_finds_npm() {
        let mock = MockProcFs::new()
            .process_with_exe(1, "init", None, "/sbin/init")
            .process_with_exe(50, "npm", Some(1), "/usr/local/bin/npm")
            .process_with_exe(100, "node", Some(50), "/usr/local/bin/node");

        let lineage = ProcessLineage::trace(100, &mock).expect("lineage should succeed");
        assert!(
            lineage.has_known_package_manager(),
            "verified npm in lineage should be detected"
        );
    }

    #[test]
    fn has_known_package_manager_false_for_unknown() {
        let mock = MockProcFs::new()
            .process(1, "init", None)
            .process(50, "bash", Some(1))
            .process(100, "curl", Some(50));

        let lineage = ProcessLineage::trace(100, &mock).expect("lineage should succeed");
        assert!(
            !lineage.has_known_package_manager(),
            "unknown processes should not be detected as package managers"
        );
    }

    #[test]
    fn lineage_unknown_process_not_recognised() {
        assert!(!is_known_package_manager("curl"));
        assert!(!is_known_package_manager("python3"));
        assert!(!is_known_package_manager("bash"));
    }

    #[test]
    fn root_ancestor_returns_last_in_chain() {
        let mock = MockProcFs::new()
            .process(1, "init", None)
            .process(50, "bash", Some(1))
            .process(100, "python3", Some(50));

        let lineage = ProcessLineage::trace(100, &mock).expect("lineage should succeed");

        let root = lineage.root_ancestor();
        assert!(
            root.is_some(),
            "root_ancestor should return Some for non-empty chain"
        );
        let root = root.expect("just checked");
        assert_eq!(root.name, "init");
        assert_eq!(root.pid, 1);
    }

    #[test]
    fn root_ancestor_single_process() {
        let mock = MockProcFs::new().process(42, "solo", None);

        let lineage = ProcessLineage::trace(42, &mock).expect("lineage should succeed");

        let root = lineage.root_ancestor();
        assert!(root.is_some());
        let root = root.expect("just checked");
        assert_eq!(root.name, "solo");
        assert_eq!(root.pid, 42);
    }

    #[test]
    fn system_proc_source_reads_current_process() {
        let source = SystemProcSource;
        let pid = std::process::id();
        let info = source.get_process_info(pid);
        if info.is_none() && !system_proc_source_available_for_tests(pid) {
            return;
        }
        // We should be able to read our own process info
        assert!(info.is_some(), "should be able to read own process info");
        if let Some(info) = info {
            assert_eq!(info.pid, pid);
            assert!(!info.name.is_empty());
        }
    }

    #[cfg(target_os = "macos")]
    fn system_proc_source_available_for_tests(pid: u32) -> bool {
        std::process::Command::new("ps")
            .args(["-o", "comm=", "-p", &pid.to_string()])
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    #[cfg(not(target_os = "macos"))]
    fn system_proc_source_available_for_tests(_pid: u32) -> bool {
        true
    }

    #[test]
    fn system_proc_source_returns_none_for_nonexistent_pid() {
        let source = SystemProcSource;
        // PID 0 or very large PIDs shouldn't resolve to a normal process
        let info = source.get_process_info(4_294_967_295);
        assert!(info.is_none());
    }

    #[test]
    fn lineage_exe_mismatch_treated_as_unknown() {
        // A process named "pip" but with an exe path that doesn't contain "pip"
        // should be treated as UnknownCreator (potential name impersonation).
        // The creator is "installer" (not python), avoiding SuspiciousPythonStartup.
        let mock = MockProcFs::new()
            .process_with_exe(100, "pip", None, "/tmp/malware")
            .process(101, "installer", Some(100));

        let lineage = ProcessLineage::trace(101, &mock).expect("lineage should succeed");
        let assessment = lineage.assess_pth_creation();
        assert_eq!(
            assessment,
            LineageAssessment::UnknownCreator,
            "process named pip with mismatched exe should not be trusted"
        );
    }

    #[test]
    fn lineage_exe_match_treated_as_legitimate() {
        // A process named "pip" with an exe path that contains "pip"
        // should be treated as LegitimatePackageManager.
        let mock = MockProcFs::new()
            .process_with_exe(100, "pip", None, "/usr/bin/pip")
            .process(101, "python3.12", Some(100));

        let lineage = ProcessLineage::trace(101, &mock).expect("lineage should succeed");
        let assessment = lineage.assess_pth_creation();
        assert_eq!(assessment, LineageAssessment::LegitimatePackageManager);
    }

    #[test]
    fn lineage_no_exe_not_trusted() {
        // A process named "pip" with no exe path (None) must fail closed and
        // NOT be trusted as LegitimatePackageManager.
        let mock =
            MockProcFs::new()
                .process(100, "pip", None)
                .process(101, "python3.12", Some(100));

        let lineage = ProcessLineage::trace(101, &mock).expect("lineage should succeed");
        assert_eq!(
            lineage.assess_pth_creation(),
            LineageAssessment::SuspiciousPythonStartup
        );
        assert!(
            !lineage.has_known_package_manager(),
            "has_known_package_manager must also reject missing exe"
        );
    }

    #[test]
    fn lineage_rejects_temp_dir_and_substring_impersonation() {
        // 1. /tmp/pip — temp directory must be rejected
        let mock_tmp = MockProcFs::new()
            .process_with_exe(100, "pip", None, "/tmp/pip")
            .process(101, "installer", Some(100));
        let lineage_tmp = ProcessLineage::trace(101, &mock_tmp).expect("trace");
        assert_eq!(
            lineage_tmp.assess_pth_creation(),
            LineageAssessment::UnknownCreator
        );
        assert!(!lineage_tmp.has_known_package_manager());

        // 2. /tmp/bin/pip — bin inside /tmp must still be rejected
        let mock_tmp_bin = MockProcFs::new()
            .process_with_exe(100, "pip", None, "/tmp/bin/pip")
            .process(101, "installer", Some(100));
        let lineage_tmp_bin = ProcessLineage::trace(101, &mock_tmp_bin).expect("trace");
        assert_eq!(
            lineage_tmp_bin.assess_pth_creation(),
            LineageAssessment::UnknownCreator
        );

        // 3. /usr/bin/pip-evil — substring match must be rejected
        let mock_substr = MockProcFs::new()
            .process_with_exe(100, "pip", None, "/usr/bin/pip-evil")
            .process(101, "installer", Some(100));
        let lineage_substr = ProcessLineage::trace(101, &mock_substr).expect("trace");
        assert_eq!(
            lineage_substr.assess_pth_creation(),
            LineageAssessment::UnknownCreator
        );

        // 4. Windows standard path C:\Python312\Scripts\pip.exe — accepted
        let mock_win = MockProcFs::new()
            .process_with_exe(100, "pip.exe", None, r"C:\Python312\Scripts\pip.exe")
            .process(101, "python.exe", Some(100));
        let lineage_win = ProcessLineage::trace(101, &mock_win).expect("trace");
        assert_eq!(
            lineage_win.assess_pth_creation(),
            LineageAssessment::LegitimatePackageManager
        );
        assert!(lineage_win.has_known_package_manager());
    }

    #[test]
    fn lineage_breaks_cleanly_when_ancestor_inaccessible() {
        // Simulate macOS non-root where PID 1 (launchd) is not accessible (returns None),
        // while child PID 100 and parent PID 50 are readable.
        let mock = MockProcFs::new()
            // PID 1 intentionally omitted from mock
            .process_with_exe(50, "pip", Some(1), "/usr/bin/pip")
            .process_with_exe(100, "python3", Some(50), "/usr/bin/python3");

        let lineage = ProcessLineage::trace(100, &mock)
            .expect("should return collected chain instead of ProcessNotFound");
        assert_eq!(lineage.depth(), 2);
        assert_eq!(
            lineage.assess_pth_creation(),
            LineageAssessment::LegitimatePackageManager
        );
    }
}

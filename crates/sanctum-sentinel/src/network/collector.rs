//! Platform-specific network connection collection.
//!
//! Collects current network connections from OS-specific sources.
//! On macOS: parses `lsof -i -n -P -F pcnPt` output.
//! On Linux: parses `/proc/net/tcp` and `/proc/net/tcp6`.
//! On unsupported platforms: returns an empty set.

use std::collections::HashSet;
use std::net::SocketAddr;

use super::ConnectionInfo;

/// Collect current network connections, returning an empty set on collector
/// error. Prefer [`try_collect_connections`] when callers need to distinguish
/// collection failures from an empty snapshot.
#[allow(clippy::unused_async)] // Linux impl is sync but callers require a uniform async API
pub async fn collect_connections() -> HashSet<ConnectionInfo> {
    try_collect_connections().await.unwrap_or_default()
}

/// Collect current network connections, returning `Err` if the underlying OS
/// query failed or timed out so callers can preserve prior snapshot state.
///
/// # Errors
///
/// Returns a human-readable error message when collection fails or times out.
#[allow(clippy::unused_async)] // Linux impl is sync but callers require a uniform async API
pub async fn try_collect_connections() -> Result<HashSet<ConnectionInfo>, String> {
    #[cfg(target_os = "macos")]
    {
        collect_macos().await
    }
    #[cfg(target_os = "linux")]
    {
        collect_linux()
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows().await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Ok(HashSet::new())
    }
}

#[cfg(target_os = "windows")]
async fn collect_windows() -> Result<HashSet<ConnectionInfo>, String> {
    use tokio::process::Command;
    use tokio::time::{timeout, Duration};

    let script = "Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | ConvertTo-Json -Compress";
    let result = timeout(
        Duration::from_secs(10),
        Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output(),
    )
    .await;
    match result {
        Ok(Ok(output)) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            Ok(parse_get_net_tcp_connection_json(&stdout))
        }
        Ok(Ok(output)) => Err(format!(
            "powershell Get-NetTCPConnection exited with status {}",
            output.status
        )),
        Ok(Err(e)) => Err(format!("failed to spawn powershell: {e}")),
        Err(_) => Err("powershell Get-NetTCPConnection timed out after 10s".to_string()),
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_get_net_tcp_connection_json(output: &str) -> HashSet<ConnectionInfo> {
    let mut connections = HashSet::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(output.trim()) else {
        return connections;
    };
    if value.is_null() {
        return connections;
    }
    let rows: Vec<&serde_json::Value> = value
        .as_array()
        .map_or_else(|| vec![&value], |arr| arr.iter().collect());
    for row in rows {
        let Some(local_addr) = parse_windows_socket(row, "LocalAddress", "LocalPort") else {
            continue;
        };
        let Some(remote_addr) = parse_windows_socket(row, "RemoteAddress", "RemotePort") else {
            continue;
        };
        let pid = row
            .get("OwningProcess")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        connections.insert(ConnectionInfo {
            pid,
            process_name: None,
            local_addr,
            remote_addr,
        });
    }
    connections
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_socket(
    row: &serde_json::Value,
    host_key: &str,
    port_key: &str,
) -> Option<SocketAddr> {
    let host = row.get(host_key)?.as_str()?;
    let port = row
        .get(port_key)?
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::from((ip, port)));
    }
    None
}

/// Collect network connections on macOS using `lsof`.
///
/// Uses `tokio::process::Command` with a 30-second timeout to prevent
/// the daemon from hanging indefinitely if `lsof` stalls.
#[cfg(target_os = "macos")]
async fn collect_macos() -> Result<HashSet<ConnectionInfo>, String> {
    use tokio::process::Command;
    use tokio::time::{timeout, Duration};

    let result = timeout(
        Duration::from_secs(30),
        Command::new("lsof")
            .args(["+c", "0", "-i", "-n", "-P", "-F", "pcnPt"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output(),
    )
    .await;

    match result {
        Ok(Ok(out)) => {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                Ok(parse_lsof_output(&stdout))
            } else if out.status.code() == Some(1) && out.stdout.is_empty() {
                // lsof exits with code 1 when no matching network files are open.
                Ok(HashSet::new())
            } else {
                Err(format!("lsof exited with status {}", out.status))
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(%e, "failed to run lsof for network collection");
            Err(format!("failed to run lsof: {e}"))
        }
        Err(_elapsed) => {
            tracing::warn!("lsof timed out after 30s during network collection");
            Err("lsof timed out after 30s".to_string())
        }
    }
}

/// Parse lsof `-F pcnPt` field-mode output into connection info.
///
/// The lsof `-F` output uses single-character field identifiers:
/// - `p` = PID
/// - `c` = command name
/// - `n` = connection name (e.g., `127.0.0.1:8080->93.184.216.34:443`)
/// - `P` = protocol (TCP/UDP)
/// - `t` = type (IPv4/IPv6)
///
/// Records are delimited by `p` lines (new process) and `f` lines (new file descriptor).
/// We only care about TCP connections that have both local and remote addresses.
#[cfg(any(target_os = "macos", test))]
#[must_use]
fn parse_lsof_output(output: &str) -> HashSet<ConnectionInfo> {
    let mut connections = HashSet::new();
    let mut current_pid: Option<u32> = None;
    let mut current_command: Option<String> = None;
    let mut current_protocol: Option<String> = None;

    for line in output.lines() {
        if line.is_empty() {
            continue;
        }

        // Safe to index: we checked the line is non-empty
        let field_id = line.as_bytes()[0];
        // Use safe slicing to avoid panic on unexpected multi-byte UTF-8 first char
        let value = line.get(1..).unwrap_or("");

        match field_id {
            b'p' => {
                current_pid = value.parse::<u32>().ok();
                current_command = None;
                current_protocol = None;
            }
            b'f' => {
                // New file descriptor record: reset per-fd protocol so a prior
                // TCP socket's protocol cannot bleed into a non-TCP descriptor.
                current_protocol = None;
            }
            b'c' => {
                current_command = Some(value.to_owned());
            }
            b'P' => {
                current_protocol = Some(value.to_owned());
            }
            b'n' => {
                // Only process TCP connections
                let is_tcp = current_protocol
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case("tcp"));
                if !is_tcp {
                    continue;
                }

                // Parse connection string like "127.0.0.1:8080->93.184.216.34:443"
                // or "[::1]:8080->[::1]:443" for IPv6
                if let Some(conn) =
                    parse_connection_name(value, current_pid, current_command.as_deref())
                {
                    connections.insert(conn);
                }
            }
            _ => {}
        }
    }

    connections
}

/// Parse a connection name string from lsof into a `ConnectionInfo`.
///
/// Expected formats:
/// - `local_ip:port->remote_ip:port` (established connection)
/// - `*:port` (listening, no remote -- skipped)
/// - `local_ip:port` (listening or partial -- skipped)
#[cfg(any(target_os = "macos", test))]
fn parse_connection_name(
    name: &str,
    pid: Option<u32>,
    command: Option<&str>,
) -> Option<ConnectionInfo> {
    // We need the "->" separator for an established connection
    let (local_str, remote_str) = name.split_once("->")?;

    let local_addr = parse_socket_addr(local_str)?;
    let remote_addr = parse_socket_addr(remote_str)?;

    Some(ConnectionInfo {
        pid,
        process_name: command.map(ToOwned::to_owned),
        local_addr,
        remote_addr,
    })
}

/// Parse a socket address string, handling both IPv4 and IPv6 lsof formats,
/// including link-local IPv6 addresses with `%scope` identifiers (e.g.
/// `[fe80::1%en0]:443` or `fe80::1%en0:443`).
#[cfg(any(target_os = "macos", test))]
fn parse_socket_addr(s: &str) -> Option<SocketAddr> {
    // Try direct parse first (handles standard IPv4 and bracketed IPv6 without scope)
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }

    // Bracketed IPv6 with optional %scope: `[fe80::1%en0]:443`
    if let Some(rest) = s.strip_prefix('[') {
        let (host_with_scope, port_str) = rest.split_once("]:")?;
        let host = host_with_scope.split('%').next()?;
        let port: u16 = port_str.parse().ok()?;
        let ipv6: std::net::Ipv6Addr = host.parse().ok()?;
        return Some(SocketAddr::from((ipv6, port)));
    }

    // lsof IPv6 format without brackets: `::1:8080`, `2001:db8::1:443`, or `fe80::1%en0:443`
    let last_colon = s.rfind(':')?;
    let host_with_scope = &s[..last_colon];
    let host = host_with_scope.split('%').next()?;
    let port_str = &s[last_colon + 1..];
    let port: u16 = port_str.parse().ok()?;

    let ipv6: std::net::Ipv6Addr = host.parse().ok()?;
    Some(SocketAddr::from((ipv6, port)))
}

/// Extract the socket inode number from a Linux `/proc/<pid>/fd/*` symlink
/// target such as `socket:[12345]`.
#[cfg(any(target_os = "linux", test))]
fn parse_socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|num| num.parse::<u64>().ok())
}

/// Build a mapping of Linux socket inode -> `(pid, process_name)` by scanning
/// `/proc/<pid>/fd/*`.
#[cfg(target_os = "linux")]
fn build_linux_socket_inode_map() -> std::collections::HashMap<u64, (u32, Option<String>)> {
    use std::collections::HashMap;
    use std::fs;

    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in proc_entries.flatten() {
        let pid_os = entry.file_name();
        let Some(pid_str) = pid_os.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };

        let mut cached_comm: Option<Option<String>> = None;
        for fd_entry in fds.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(inode) = target.to_str().and_then(parse_socket_inode) else {
                continue;
            };
            let comm = cached_comm
                .get_or_insert_with(|| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .ok()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                })
                .clone();
            map.entry(inode).or_insert((pid, comm));
        }
    }

    map
}

/// Collect network connections on Linux by parsing `/proc/net/tcp` and `/proc/net/tcp6`,
/// attributing sockets to processes via `/proc/<pid>/fd` inode lookup.
#[cfg(target_os = "linux")]
fn collect_linux() -> Result<HashSet<ConnectionInfo>, String> {
    let inode_map = build_linux_socket_inode_map();
    let mut connections = HashSet::new();
    let mut read_any = false;
    let mut last_err = None;

    for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
        match std::fs::read_to_string(path) {
            Ok(contents) => {
                read_any = true;
                let parsed = parse_proc_net_tcp_with_inodes(
                    &contents,
                    *path == "/proc/net/tcp6",
                    &inode_map,
                );
                connections.extend(parsed);
            }
            Err(e) => {
                tracing::warn!(path, %e, "failed to read proc net tcp");
                last_err = Some(format!("failed to read {path}: {e}"));
            }
        }
    }

    if !read_any {
        return Err(last_err.unwrap_or_else(|| "failed to read /proc/net/tcp*".to_string()));
    }

    Ok(connections)
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` format without inode attribution.
#[must_use]
#[cfg(test)]
fn parse_proc_net_tcp(contents: &str, is_ipv6: bool) -> HashSet<ConnectionInfo> {
    parse_proc_net_tcp_with_inodes(contents, is_ipv6, &std::collections::HashMap::new())
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` format, enriching connections with
/// `(pid, process_name)` via the provided socket inode map.
///
/// Each line (after the header) has fields:
/// ```text
///   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
///   0: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 12345
/// ```
///
/// Addresses are in hex: `AABBCCDD:PORT` for IPv4.
/// State 01 = ESTABLISHED.
#[must_use]
#[cfg(any(target_os = "linux", test))]
#[allow(clippy::similar_names)]
fn parse_proc_net_tcp_with_inodes(
    contents: &str,
    is_ipv6: bool,
    inode_map: &std::collections::HashMap<u64, (u32, Option<String>)>,
) -> HashSet<ConnectionInfo> {
    let mut connections = HashSet::new();

    for line in contents.lines().skip(1) {
        // Skip header
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }

        let local_str = fields[1];
        let remote_str = fields[2];
        let state_str = fields[3];

        // Only interested in ESTABLISHED (01) connections
        if state_str != "01" {
            continue;
        }

        let local_addr = if is_ipv6 {
            parse_proc_hex_addr_v6(local_str)
        } else {
            parse_proc_hex_addr_v4(local_str)
        };
        let remote_addr = if is_ipv6 {
            parse_proc_hex_addr_v6(remote_str)
        } else {
            parse_proc_hex_addr_v4(remote_str)
        };

        let inode = fields.get(9).and_then(|s| s.parse::<u64>().ok());
        let (pid, process_name) = inode
            .filter(|&ino| ino != 0)
            .and_then(|ino| inode_map.get(&ino))
            .map_or((None, None), |(p, name)| (Some(*p), name.clone()));

        if let (Some(local), Some(remote)) = (local_addr, remote_addr) {
            connections.insert(ConnectionInfo {
                pid,
                process_name,
                local_addr: local,
                remote_addr: remote,
            });
        }
    }

    connections
}

/// Parse a hex address from `/proc/net/tcp` format: `0100007F:1F90`.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_hex_addr_v4(hex_addr: &str) -> Option<SocketAddr> {
    let (addr_hex, port_hex) = hex_addr.split_once(':')?;
    let addr_u32 = u32::from_str_radix(addr_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    // /proc/net/tcp stores addresses in native byte order (little-endian on x86)
    let ip = std::net::Ipv4Addr::from(addr_u32.to_be());
    Some(SocketAddr::from((ip, port)))
}

/// Parse a hex IPv6 address from `/proc/net/tcp6` format.
///
/// Format: `00000000000000000000000001000000:1F90`
/// The address is 32 hex chars (128 bits) followed by `:PORT`.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_hex_addr_v6(hex_addr: &str) -> Option<SocketAddr> {
    let (addr_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if addr_hex.len() != 32 {
        return None;
    }

    // Parse as 4 groups of 4 bytes (32-bit words), each in native byte order
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let start = i * 8;
        let word = u32::from_str_radix(addr_hex.get(start..start + 8)?, 16).ok()?;
        let word_bytes = word.to_be_bytes();
        // Each 32-bit word is stored in host byte order in /proc, but we read as big-endian
        // and need to swap to get the actual bytes
        octets[i * 4] = word_bytes[3];
        octets[i * 4 + 1] = word_bytes[2];
        octets[i * 4 + 2] = word_bytes[1];
        octets[i * 4 + 3] = word_bytes[0];
    }

    let ip = std::net::Ipv6Addr::from(octets);
    Some(SocketAddr::from((ip, port)))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_lsof_basic_tcp_connection() {
        let output = "\
p1234
cchrome
PTCP
tIPv4
n127.0.0.1:52341->93.184.216.34:443
";
        let connections = parse_lsof_output(output);
        assert_eq!(connections.len(), 1);

        let conn = connections.iter().next().unwrap();
        assert_eq!(conn.pid, Some(1234));
        assert_eq!(conn.process_name.as_deref(), Some("chrome"));
        assert_eq!(
            conn.local_addr,
            "127.0.0.1:52341".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            conn.remote_addr,
            "93.184.216.34:443".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn parse_get_net_tcp_connection_json_object() {
        let json = r#"{"LocalAddress":"127.0.0.1","LocalPort":5000,"RemoteAddress":"93.184.216.34","RemotePort":443,"OwningProcess":1234}"#;
        let connections = parse_get_net_tcp_connection_json(json);
        assert_eq!(connections.len(), 1);
        let conn = connections.iter().next().expect("connection");
        assert_eq!(conn.pid, Some(1234));
        assert_eq!(conn.remote_addr.port(), 443);
    }

    #[test]
    fn parse_get_net_tcp_connection_json_array_and_empty() {
        let json = r#"[{"LocalAddress":"::1","LocalPort":5000,"RemoteAddress":"::1","RemotePort":443,"OwningProcess":1234}]"#;
        assert_eq!(parse_get_net_tcp_connection_json(json).len(), 1);
        assert!(parse_get_net_tcp_connection_json("null").is_empty());
        assert!(parse_get_net_tcp_connection_json("{bad").is_empty());
    }

    #[test]
    fn parse_lsof_multiple_processes() {
        let output = "\
p1234
cchrome
PTCP
tIPv4
n127.0.0.1:52341->93.184.216.34:443
p5678
cfirefox
PTCP
tIPv4
n192.168.1.10:43210->10.0.0.1:8080
";
        let connections = parse_lsof_output(output);
        assert_eq!(connections.len(), 2);
    }

    #[test]
    fn parse_lsof_skips_udp() {
        let output = "\
p1234
cdns
PUDP
tIPv4
n127.0.0.1:53->8.8.8.8:53
";
        let connections = parse_lsof_output(output);
        assert_eq!(connections.len(), 0);
    }

    #[test]
    fn parse_lsof_skips_listening_sockets() {
        let output = "\
p1234
cnginx
PTCP
tIPv4
n*:80
";
        let connections = parse_lsof_output(output);
        assert_eq!(connections.len(), 0);
    }

    #[test]
    fn parse_lsof_realistic_fixture() {
        let output = "\
p502
cloginwindow
PUDP
tIPv4
n*:*
p1001
cGoogle Chrome
PTCP
tIPv4
n192.168.1.5:52341->142.250.80.46:443
PTCP
tIPv4
n192.168.1.5:52342->151.101.1.69:443
p1002
cslack
PTCP
tIPv4
n192.168.1.5:52400->34.120.208.132:443
p1003
cpython3
PTCP
tIPv4
n127.0.0.1:5000->127.0.0.1:52500
";
        let connections = parse_lsof_output(output);
        // Should have 4 TCP connections (loginwindow UDP is skipped)
        assert_eq!(connections.len(), 4);

        // Verify Chrome connections
        let chrome_conns: Vec<&ConnectionInfo> = connections
            .iter()
            .filter(|c| c.process_name.as_deref() == Some("Google Chrome"))
            .collect();
        assert_eq!(chrome_conns.len(), 2);
        assert!(chrome_conns.iter().all(|c| c.pid == Some(1001)));
    }

    #[test]
    fn parse_lsof_ipv6_connection() {
        let output = "\
p1234
cnode
PTCP
tIPv6
n[::1]:3000->[::1]:52500
";
        let connections = parse_lsof_output(output);
        assert_eq!(connections.len(), 1);

        let conn = connections.iter().next().unwrap();
        assert_eq!(conn.pid, Some(1234));
        assert_eq!(conn.process_name.as_deref(), Some("node"));
    }

    #[test]
    fn parse_lsof_empty_output() {
        let connections = parse_lsof_output("");
        assert!(connections.is_empty());
    }

    #[test]
    fn parse_proc_net_tcp_basic() {
        let contents = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346
";
        let connections = parse_proc_net_tcp(contents, false);
        // Only state 01 (ESTABLISHED) connections
        assert_eq!(connections.len(), 1);

        let conn = connections.iter().next().unwrap();
        // 0100007F = 127.0.0.1 (in /proc's byte order)
        assert_eq!(conn.local_addr.port(), 8080); // 0x1F90 = 8080
        assert_eq!(conn.remote_addr.port(), 80); // 0x0050 = 80
    }

    #[test]
    fn parse_proc_net_tcp_empty() {
        let contents = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
";
        let connections = parse_proc_net_tcp(contents, false);
        assert!(connections.is_empty());
    }

    #[test]
    fn parse_proc_net_tcp_no_established() {
        let contents = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
";
        // State 0A = LISTEN, should be skipped
        let connections = parse_proc_net_tcp(contents, false);
        assert!(connections.is_empty());
    }

    #[test]
    fn parse_socket_addr_ipv4() {
        let addr = parse_socket_addr("127.0.0.1:8080").unwrap();
        assert_eq!(addr, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_socket_addr_ipv6_bracketed() {
        let addr = parse_socket_addr("[::1]:8080").unwrap();
        assert_eq!(addr, "[::1]:8080".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_socket_addr_ipv6_unbracketed() {
        let addr = parse_socket_addr("::1:8080");
        // This should parse as IPv6 address ::1 with port 8080
        // or as IPv6 address ::0.1.1f.90 depending on parsing
        // In practice, lsof uses bracketed format for IPv6
        // The unbracketed parser splits on last colon
        assert!(addr.is_some());
    }

    #[test]
    fn parse_connection_name_established() {
        let conn = parse_connection_name(
            "192.168.1.5:52341->93.184.216.34:443",
            Some(1234),
            Some("chrome"),
        );
        assert!(conn.is_some());
        let conn = conn.unwrap();
        assert_eq!(conn.pid, Some(1234));
        assert_eq!(conn.process_name.as_deref(), Some("chrome"));
        assert_eq!(conn.remote_addr.port(), 443);
    }

    #[test]
    fn parse_connection_name_no_arrow() {
        // Listening socket, no remote address
        let conn = parse_connection_name("*:80", Some(1234), Some("nginx"));
        assert!(conn.is_none());
    }

    #[test]
    fn parse_lsof_resets_protocol_on_new_process_and_fd() {
        let output = "\
p1234
cchrome
f3
PTCP
tIPv4
n127.0.0.1:52341->93.184.216.34:443
f4
tunix
n127.0.0.1:52342->93.184.216.34:444
p5678
cother
n127.0.0.1:52343->93.184.216.34:445
";
        let connections = parse_lsof_output(output);
        // Only f3 (which explicitly had PTCP) should be parsed; f4 and p5678 have no PTCP.
        assert_eq!(connections.len(), 1);
        let conn = connections.iter().next().unwrap();
        assert_eq!(conn.pid, Some(1234));
        assert_eq!(conn.remote_addr.port(), 443);
    }

    #[test]
    fn parse_socket_addr_handles_ipv6_scope_ids() {
        let bracketed = parse_socket_addr("[fe80::1%en0]:443").expect("bracketed scoped ipv6");
        assert_eq!(bracketed, "[fe80::1]:443".parse::<SocketAddr>().unwrap());

        let unbracketed = parse_socket_addr("fe80::1%lo0:8080").expect("unbracketed scoped ipv6");
        assert_eq!(unbracketed, "[fe80::1]:8080".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_proc_net_tcp_attributes_pid_and_process_from_inode_map() {
        let contents = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 54321
";
        assert_eq!(parse_socket_inode("socket:[54321]"), Some(54321));
        assert_eq!(parse_socket_inode("pipe:[123]"), None);

        let mut inode_map = std::collections::HashMap::new();
        inode_map.insert(54321_u64, (4242_u32, Some("Dropbox".to_string())));

        let connections = parse_proc_net_tcp_with_inodes(contents, false, &inode_map);
        assert_eq!(connections.len(), 1);
        let conn = connections.iter().next().unwrap();
        assert_eq!(conn.pid, Some(4242));
        assert_eq!(conn.process_name.as_deref(), Some("Dropbox"));
    }
}

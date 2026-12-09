//! Network anomaly detection heuristics.
//!
//! Checks individual connections against the configured rules to
//! detect blocklisted destinations and unusual port usage.

use std::net::IpAddr;

use sanctum_types::config::NetworkConfig;

use super::{AnomalyKind, ConnectionInfo, NetworkEvent};

/// Normalise an IP address to its canonical representation, unwrapping
/// IPv4-mapped IPv6 addresses (e.g. `::ffff:10.0.0.99` → `10.0.0.99`).
const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Match `target` against a single IP address or CIDR prefix (e.g. `10.0.0.0/8`,
/// `2001:db8::/32`), handling IPv4-mapped IPv6 and non-canonical IPv6 forms.
fn ip_matches_entry(target: IpAddr, entry: &str) -> bool {
    let target = canonicalize_ip(target);
    let entry = entry.trim();

    if let Some((net_str, prefix_str)) = entry.split_once('/') {
        let Ok(raw_net) = net_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(mut prefix_len) = prefix_str.trim().parse::<u32>() else {
            return false;
        };

        let net = match raw_net {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), |v4| {
                if prefix_len >= 96 {
                    prefix_len -= 96;
                    IpAddr::V4(v4)
                } else {
                    IpAddr::V6(v6)
                }
            }),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };

        return match (target, net) {
            (IpAddr::V4(t), IpAddr::V4(n)) => {
                if prefix_len > 32 {
                    return false;
                }
                if prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - prefix_len);
                (u32::from(t) & mask) == (u32::from(n) & mask)
            }
            (IpAddr::V6(t), IpAddr::V6(n)) => {
                if prefix_len > 128 {
                    return false;
                }
                if prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - prefix_len);
                (u128::from(t) & mask) == (u128::from(n) & mask)
            }
            _ => false,
        };
    }

    entry
        .parse::<IpAddr>()
        .ok()
        .is_some_and(|parsed| canonicalize_ip(parsed) == target)
}

/// Check a connection for anomalies.
///
/// Returns `Some(NetworkEvent)` if an anomaly is detected, `None` otherwise.
///
/// **Precedence**: Allowlisted destinations skip all anomaly checks
/// including blocklist checks. To block an allowlisted destination,
/// remove it from the allowlist first.
///
/// After the allowlist, checks are: blocklist, then port heuristics.
#[must_use]
pub fn check(conn: &ConnectionInfo, config: &NetworkConfig) -> Option<NetworkEvent> {
    // Allowlisted destinations skip all anomaly checks including blocklist
    // checks. To block an allowlisted destination, remove it from the
    // allowlist first.
    if is_destination_allowlisted(conn, config) {
        return None;
    }

    // Check blocklist first (highest priority)
    if let Some(event) = check_blocklist(conn, config) {
        return Some(event);
    }

    // Check for unusual port
    if let Some(event) = check_unusual_port(conn, config) {
        return Some(event);
    }

    None
}

/// Check if a destination IP is in the configured allowlist (supports single
/// IPs, IPv4-mapped IPv6 normalisation, and CIDR ranges).
///
/// Allowlisted destinations skip all anomaly checks including blocklist
/// checks. To block an allowlisted destination, remove it from the
/// allowlist first.
fn is_destination_allowlisted(conn: &ConnectionInfo, config: &NetworkConfig) -> bool {
    let remote_ip = conn.remote_addr.ip();
    config
        .destination_allowlist
        .iter()
        .any(|entry| ip_matches_entry(remote_ip, entry))
}

/// Check if `remote_addr.ip()` matches any entry in `config.destination_blocklist`.
///
/// Parses IP addresses canonically (normalising IPv4-mapped IPv6 such as
/// `::ffff:10.0.0.99` and non-canonical IPv6 spellings) and supports CIDR
/// prefix matching (e.g. `10.0.0.0/8`, `2001:db8::/32`).
fn check_blocklist(conn: &ConnectionInfo, config: &NetworkConfig) -> Option<NetworkEvent> {
    let remote_ip = conn.remote_addr.ip();
    let canonical_ip = canonicalize_ip(remote_ip);

    for entry in &config.destination_blocklist {
        if ip_matches_entry(remote_ip, entry) {
            return Some(NetworkEvent::BlocklistedDestination {
                pid: conn.pid,
                process_name: conn.process_name.clone(),
                remote_addr: conn.remote_addr,
                reason: format!("destination IP {canonical_ip} is blocklisted (matched {entry})"),
            });
        }
    }

    None
}

/// Check if a connection uses an unusual port.
///
/// A port is considered unusual if:
/// - It is NOT in `config.safe_ports`, AND
/// - The process is NOT in `config.process_allowlist`
fn check_unusual_port(conn: &ConnectionInfo, config: &NetworkConfig) -> Option<NetworkEvent> {
    let remote_port = conn.remote_addr.port();

    // If the port is in the safe list, no alert
    if config.safe_ports.contains(&remote_port) {
        return None;
    }

    // If the process is in the allowlist, no alert
    if let Some(ref name) = conn.process_name {
        if config.process_allowlist.iter().any(|a| a == name) {
            return None;
        }
    }

    Some(NetworkEvent::AnomalousConnection {
        pid: conn.pid,
        process_name: conn.process_name.clone(),
        local_addr: conn.local_addr,
        remote_addr: conn.remote_addr,
        anomaly: AnomalyKind::UnusualPort,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn make_conn(process_name: Option<&str>, remote: &str) -> ConnectionInfo {
        ConnectionInfo {
            pid: Some(1234),
            process_name: process_name.map(ToOwned::to_owned),
            local_addr: "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
            remote_addr: remote.parse::<SocketAddr>().unwrap(),
        }
    }

    fn default_config() -> NetworkConfig {
        NetworkConfig::default()
    }

    #[test]
    fn safe_port_no_alert() {
        let conn = make_conn(Some("chrome"), "93.184.216.34:443");
        let config = default_config();
        assert!(check(&conn, &config).is_none());
    }

    #[test]
    fn safe_port_22_no_alert() {
        let conn = make_conn(Some("ssh"), "10.0.0.1:22");
        let config = default_config();
        assert!(check(&conn, &config).is_none());
    }

    #[test]
    fn unusual_port_triggers_alert() {
        let conn = make_conn(Some("suspicious"), "10.0.0.1:4444");
        let config = default_config();
        let event = check(&conn, &config);
        assert!(event.is_some());
        match event.unwrap() {
            NetworkEvent::AnomalousConnection { anomaly, .. } => {
                assert_eq!(anomaly, AnomalyKind::UnusualPort);
            }
            other => panic!("expected AnomalousConnection, got: {other:?}"),
        }
    }

    #[test]
    fn allowlisted_process_unusual_port_no_alert() {
        let conn = make_conn(Some("Dropbox"), "10.0.0.1:4444");
        let config = default_config();
        // Dropbox is in the default process allowlist
        assert!(check(&conn, &config).is_none());
    }

    #[test]
    fn blocklisted_destination_triggers_alert() {
        let conn = make_conn(Some("curl"), "10.0.0.99:443");
        let mut config = default_config();
        config.destination_blocklist = vec!["10.0.0.99".to_owned()];
        let event = check(&conn, &config);
        assert!(event.is_some());
        match event.unwrap() {
            NetworkEvent::BlocklistedDestination { reason, .. } => {
                assert!(reason.contains("10.0.0.99"));
                assert!(reason.contains("blocklisted"));
            }
            other => panic!("expected BlocklistedDestination, got: {other:?}"),
        }
    }

    #[test]
    fn blocklist_takes_priority_over_port_check() {
        // Even on a safe port, blocklist should fire
        let conn = make_conn(Some("curl"), "10.0.0.99:443");
        let mut config = default_config();
        config.destination_blocklist = vec!["10.0.0.99".to_owned()];
        let event = check(&conn, &config);
        assert!(event.is_some());
        assert!(matches!(
            event.unwrap(),
            NetworkEvent::BlocklistedDestination { .. }
        ));
    }

    #[test]
    fn non_blocklisted_destination_no_blocklist_alert() {
        let conn = make_conn(Some("curl"), "93.184.216.34:443");
        let mut config = default_config();
        config.destination_blocklist = vec!["10.0.0.99".to_owned()];
        // Not blocklisted AND on safe port -> no alert
        assert!(check(&conn, &config).is_none());
    }

    #[test]
    fn unknown_process_unusual_port_triggers_alert() {
        // No process name at all -> should still alert on unusual port
        let conn = make_conn(None, "10.0.0.1:4444");
        let config = default_config();
        let event = check(&conn, &config);
        assert!(event.is_some());
        match event.unwrap() {
            NetworkEvent::AnomalousConnection { anomaly, .. } => {
                assert_eq!(anomaly, AnomalyKind::UnusualPort);
            }
            other => panic!("expected AnomalousConnection, got: {other:?}"),
        }
    }

    #[test]
    fn empty_blocklist_no_blocklist_alerts() {
        let conn = make_conn(Some("curl"), "10.0.0.99:443");
        let config = default_config();
        // Default config has empty blocklist
        assert!(check(&conn, &config).is_none());
    }

    #[test]
    fn custom_safe_ports_are_respected() {
        let conn = make_conn(Some("myapp"), "10.0.0.1:9999");
        let mut config = default_config();
        config.safe_ports.push(9999);
        assert!(check(&conn, &config).is_none());
    }

    // ============================================================
    // DESTINATION ALLOWLIST (W5)
    // ============================================================

    #[test]
    fn allowlisted_destination_not_flagged_on_unusual_port() {
        // Without allowlist, an unusual port triggers an alert
        let conn = make_conn(Some("myapp"), "10.0.0.50:4444");
        let config = default_config();
        assert!(check(&conn, &config).is_some());

        // With allowlist, the same destination should be skipped
        let mut config_with_al = default_config();
        config_with_al.destination_allowlist = vec!["10.0.0.50".to_owned()];
        assert!(check(&conn, &config_with_al).is_none());
    }

    #[test]
    fn allowlisted_destination_overrides_blocklist() {
        // If a destination is both allowlisted and blocklisted,
        // the allowlist wins (checked first)
        let conn = make_conn(Some("curl"), "10.0.0.99:443");
        let mut config = default_config();
        config.destination_blocklist = vec!["10.0.0.99".to_owned()];
        config.destination_allowlist = vec!["10.0.0.99".to_owned()];
        assert!(check(&conn, &config).is_none());
    }

    #[test]
    fn non_allowlisted_destination_still_flagged() {
        let conn = make_conn(Some("suspicious"), "10.0.0.1:4444");
        let mut config = default_config();
        config.destination_allowlist = vec!["10.0.0.50".to_owned()];
        // 10.0.0.1 is NOT in the allowlist, should still be flagged
        assert!(check(&conn, &config).is_some());
    }

    #[test]
    fn blocklist_normalizes_ipv4_mapped_ipv6_and_noncanonical_ipv6() {
        let mut config = default_config();
        config.destination_blocklist = vec![
            "10.0.0.99".to_owned(),
            "2001:0db8:0000:0000:0000:0000:0000:0001".to_owned(),
        ];

        // IPv4-mapped IPv6 targeting blocklisted IPv4
        let mapped_conn = make_conn(Some("curl"), "[::ffff:10.0.0.99]:443");
        assert!(matches!(
            check(&mapped_conn, &config),
            Some(NetworkEvent::BlocklistedDestination { .. })
        ));

        // Canonical IPv6 matching non-canonical blocklist entry
        let v6_conn = make_conn(Some("curl"), "[2001:db8::1]:443");
        assert!(matches!(
            check(&v6_conn, &config),
            Some(NetworkEvent::BlocklistedDestination { .. })
        ));
    }

    #[test]
    fn blocklist_supports_cidr_prefix_matching() {
        let mut config = default_config();
        config.destination_blocklist = vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()];

        let in_v4_cidr = make_conn(Some("curl"), "10.42.99.1:443");
        assert!(matches!(
            check(&in_v4_cidr, &config),
            Some(NetworkEvent::BlocklistedDestination { .. })
        ));

        // IPv4-mapped IPv6 must also match IPv4 CIDR
        let mapped_in_cidr = make_conn(Some("curl"), "[::ffff:10.42.99.1]:443");
        assert!(matches!(
            check(&mapped_in_cidr, &config),
            Some(NetworkEvent::BlocklistedDestination { .. })
        ));

        let in_v6_cidr = make_conn(Some("curl"), "[2001:db8:abcd::5]:443");
        assert!(matches!(
            check(&in_v6_cidr, &config),
            Some(NetworkEvent::BlocklistedDestination { .. })
        ));

        let outside_cidr = make_conn(Some("curl"), "93.184.216.34:443");
        assert!(check(&outside_cidr, &config).is_none());
    }
}

//! Network anomaly detection.
//!
//! Monitors outbound network connections and detects suspicious patterns
//! by comparing against a learned baseline of normal behavior.

pub mod collector;
pub mod detector;
pub mod exfiltration;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sanctum_types::config::NetworkConfig;
use tokio::sync::mpsc;

/// Fixed connection-burst heuristic fallback (bytes per new non-loopback
/// outbound connection) used when only connection-table polling (`/proc/net/tcp`
/// or `lsof`) is available.
///
/// NOTE: `/proc/net/tcp` and `lsof` do NOT expose per-socket byte counters.
/// This value is strictly a connection-burst estimate to catch high-frequency
/// beaconing/fan-out patterns; actual byte-level exfiltration tracking requires
/// feeding real transfer sizes directly into `ExfiltrationTracker::record_bytes`
/// (e.g., from the proxy or an eBPF collector). Loopback destinations
/// (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`) are excluded from burst counting.
const CONNECTION_BURST_ESTIMATE: u64 = 65_536; // 64 KB heuristic estimate

/// Returns `true` if `ip` is a loopback address, including IPv4-mapped IPv6
/// loopback addresses such as `::ffff:127.0.0.1`.
fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// A detected network event.
#[derive(Debug, Clone)]
pub enum NetworkEvent {
    /// A new outbound connection matching an anomaly pattern.
    AnomalousConnection {
        /// Process ID, if known.
        pid: Option<u32>,
        /// Process name, if known.
        process_name: Option<String>,
        /// Local socket address.
        local_addr: SocketAddr,
        /// Remote socket address.
        remote_addr: SocketAddr,
        /// The kind of anomaly detected.
        anomaly: AnomalyKind,
    },
    /// A connection to a blocklisted destination.
    BlocklistedDestination {
        /// Process ID, if known.
        pid: Option<u32>,
        /// Process name, if known.
        process_name: Option<String>,
        /// Remote socket address.
        remote_addr: SocketAddr,
        /// Reason the destination is blocklisted.
        reason: String,
    },
    /// Excessive outbound data transfer to a single host.
    DataExfiltration {
        /// Destination IP that exceeded the threshold.
        dest_ip: std::net::IpAddr,
        /// Total bytes accumulated in the current window.
        total_bytes: u64,
        /// Alert severity (warning or critical).
        alert: exfiltration::ExfiltrationAlert,
    },
}

/// The kind of anomaly detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnomalyKind {
    /// Connection to an unusual port for this process.
    UnusualPort,
    /// Connection from a process not in the baseline.
    UnexpectedProcess,
    /// Listening on a high-numbered port not in the baseline.
    SuspiciousListener,
}

/// Information about a single network connection.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// Process ID, if known.
    pub pid: Option<u32>,
    /// Process name, if known.
    pub process_name: Option<String>,
    /// Local socket address.
    pub local_addr: SocketAddr,
    /// Remote socket address.
    pub remote_addr: SocketAddr,
}

/// Watches for network anomalies by polling connection state.
pub struct NetworkWatcher {
    alive: Arc<AtomicBool>,
}

impl NetworkWatcher {
    /// Start the network watcher.
    ///
    /// Spawns a background task that polls connections at the configured interval
    /// and sends anomaly events through the provided channel. Includes
    /// per-host exfiltration volume tracking that alerts when configurable
    /// byte thresholds are exceeded within a time window.
    #[must_use]
    pub fn start(config: NetworkConfig, tx: mpsc::Sender<NetworkEvent>) -> Self {
        let alive = Arc::new(AtomicBool::new(true));
        let alive_clone = alive.clone();

        tokio::spawn(async move {
            // Guard against poll_interval_secs == 0, which would panic in tokio::time::interval.
            let poll_secs = config.poll_interval_secs.max(1);
            let mut interval = tokio::time::interval(Duration::from_secs(poll_secs));
            let mut previous_connections: HashSet<ConnectionInfo> = HashSet::new();
            let mut exfil_tracker = exfiltration::ExfiltrationTracker::new(&config);
            // Counter for periodic cleanup of expired exfiltration entries.
            let mut poll_count: u64 = 0;

            loop {
                interval.tick().await;
                if !alive_clone.load(Ordering::Acquire) {
                    break;
                }

                let current = match collector::try_collect_connections().await {
                    Ok(conns) => conns,
                    Err(err) => {
                        // Preserve `previous_connections` on collector failure/timeout
                        // instead of wiping state and re-alerting on every existing socket.
                        tracing::warn!(%err, "network connection collection failed — preserving previous snapshot");
                        continue;
                    }
                };

                // Find new connections (not in previous snapshot)
                for conn in &current {
                    if !previous_connections.contains(conn) {
                        // Check for anomalies (blocklist, unusual ports)
                        if let Some(event) = detector::check(conn, &config) {
                            if tx.send(event).await.is_err() {
                                alive_clone.store(false, Ordering::Release);
                                return;
                            }
                        }

                        // Feed connection-burst estimate to exfiltration tracker for
                        // non-loopback destinations only.
                        let dest_ip = conn.remote_addr.ip();
                        if !is_loopback_ip(dest_ip) {
                            if let Some((alert, accumulated)) =
                                exfil_tracker.record_bytes(dest_ip, CONNECTION_BURST_ESTIMATE)
                            {
                                let event = NetworkEvent::DataExfiltration {
                                    dest_ip,
                                    total_bytes: accumulated,
                                    alert,
                                };
                                if tx.send(event).await.is_err() {
                                    alive_clone.store(false, Ordering::Release);
                                    return;
                                }
                            }
                        }
                    }
                }

                previous_connections = current;

                // Periodically clean up expired exfiltration entries to prevent
                // unbounded memory growth. Every 10 polls (~5 minutes at default
                // 30-second interval).
                poll_count = poll_count.wrapping_add(1);
                if poll_count.is_multiple_of(10) {
                    exfil_tracker.cleanup_expired();
                }
            }
        });

        Self { alive }
    }

    /// Check if the watcher is still running.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Stop the watcher.
    pub fn stop(&self) {
        self.alive.store(false, Ordering::Release);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn anomaly_kind_equality() {
        assert_eq!(AnomalyKind::UnusualPort, AnomalyKind::UnusualPort);
        assert_ne!(AnomalyKind::UnusualPort, AnomalyKind::UnexpectedProcess);
    }

    #[test]
    fn connection_info_hashing() {
        let conn1 = ConnectionInfo {
            pid: Some(123),
            process_name: Some("test".to_owned()),
            local_addr: "127.0.0.1:8080".parse().unwrap(),
            remote_addr: "93.184.216.34:443".parse().unwrap(),
        };
        let conn2 = conn1.clone();

        let mut set = HashSet::new();
        set.insert(conn1);
        assert!(set.contains(&conn2));
    }

    #[tokio::test]
    async fn network_watcher_can_be_stopped() {
        let config = NetworkConfig::default();
        let (tx, _rx) = mpsc::channel(16);
        let watcher = NetworkWatcher::start(config, tx);
        assert!(watcher.is_alive());
        watcher.stop();
        // Give the spawned task a chance to see the stop signal
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!watcher.is_alive());
    }

    #[tokio::test]
    async fn network_watcher_stops_when_receiver_dropped() {
        let config = NetworkConfig {
            poll_interval_secs: 1,
            ..NetworkConfig::default()
        };
        let (tx, rx) = mpsc::channel(16);
        let watcher = NetworkWatcher::start(config, tx);
        assert!(watcher.is_alive());
        // Drop the receiver
        drop(rx);
        // The watcher will stop on its next poll when it tries to send
        // We can't guarantee timing, but it should eventually stop
        tokio::time::sleep(Duration::from_secs(3)).await;
        // Just verify it didn't panic -- the is_alive state depends on
        // whether a connection was found to trigger a send failure
    }

    #[tokio::test]
    async fn network_watcher_guards_zero_poll_interval() {
        let config = NetworkConfig {
            poll_interval_secs: 0,
            ..NetworkConfig::default()
        };
        let (tx, _rx) = mpsc::channel(16);
        let watcher = NetworkWatcher::start(config, tx);
        assert!(watcher.is_alive());
        tokio::time::sleep(Duration::from_millis(50)).await;
        watcher.stop();
    }

    #[test]
    fn loopback_ip_detection_includes_v4_v6_and_mapped() {
        assert!(is_loopback_ip("127.0.0.1".parse().unwrap()));
        assert!(is_loopback_ip("127.0.0.42".parse().unwrap()));
        assert!(is_loopback_ip("::1".parse().unwrap()));
        assert!(is_loopback_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_loopback_ip("2001:db8::1".parse().unwrap()));
    }
}

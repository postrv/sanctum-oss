//! Threat classification types.
//!
//! These types represent the core threat model: every security event is
//! classified by level, category, and the action taken in response.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Severity level for a detected threat.
///
/// Ordered from least to most severe. The `Ord` derivation ensures
/// `Info < Warning < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ThreatLevel {
    /// Informational — logged but no action taken.
    Info,
    /// Warning — potentially suspicious, may require review.
    Warning,
    /// Critical — active threat detected, immediate action taken.
    Critical,
}

/// Category of threat detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatCategory {
    /// Malicious or suspicious `.pth` file injection.
    PthInjection,
    /// Suspicious `sitecustomize.py` or `usercustomize.py` modification.
    SiteCustomize,
    /// Unexpected access to credential files (SSH keys, cloud creds, etc.).
    CredentialAccess,
    /// Anomalous network activity from a developer process.
    NetworkAnomaly,
    /// MCP tool policy violation.
    McpViolation,
    /// LLM spend budget exceeded.
    BudgetOverrun,
    /// Malicious npm lifecycle script detected (preinstall/postinstall/install).
    NpmLifecycleAttack,
    /// Excessive outbound data transfer to a single host (potential exfiltration).
    DataExfiltration,
}

/// Action taken in response to a detected threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    /// Event logged, no further action.
    Logged,
    /// Desktop notification sent to developer.
    Alerted,
    /// File moved to quarantine, replaced with empty stub.
    Quarantined,
    /// Process or network connection blocked.
    Blocked,
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Logged => f.write_str("logged"),
            Self::Alerted => f.write_str("alerted"),
            Self::Quarantined => f.write_str("quarantined"),
            Self::Blocked => f.write_str("blocked"),
        }
    }
}

/// A complete threat event record, suitable for audit logging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEvent {
    /// When the threat was detected.
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Severity classification.
    pub level: ThreatLevel,
    /// Category of the threat.
    pub category: ThreatCategory,
    /// Human-readable description of what was detected.
    pub description: String,
    /// Filesystem path that triggered the event.
    pub source_path: PathBuf,
    /// PID of the process that created/modified the file, if known.
    pub creator_pid: Option<u32>,
    /// Executable path of the creating process, if known.
    pub creator_exe: Option<PathBuf>,
    /// What action Sanctum took in response.
    pub action_taken: Action,
}

/// Format a UTC timestamp with the fractional precision used by existing audit IDs.
#[must_use]
pub fn timestamp_utc(timestamp: OffsetDateTime) -> String {
    let utc = timestamp.to_offset(time::UtcOffset::UTC);
    let (hour, minute, second, nanos) = utc.to_hms_nano();
    let fraction = if nanos == 0 {
        String::new()
    } else if nanos.is_multiple_of(1_000_000) {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{nanos:09}")
    };
    format!(
        "{}T{hour:02}:{minute:02}:{second:02}{fraction}+00:00",
        utc.date()
    )
}

impl ThreatEvent {
    /// Compute a short content-addressed ID for this event.
    ///
    /// Format: first 32 hex chars (128-bit) of SHA-256(timestamp || category || `source_path` || description).
    #[must_use]
    pub fn threat_id(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(timestamp_utc(self.timestamp).as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{:?}", self.category).as_bytes());
        hasher.update(b"|");
        hasher.update(self.source_path.to_string_lossy().as_bytes());
        hasher.update(b"|");
        hasher.update(self.description.as_bytes());
        let hash = hasher.finalize();
        hex::encode(&hash[..16])
    }
}

/// A record that a threat has been resolved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatResolution {
    /// The threat ID that was resolved.
    pub threat_id: String,
    /// When the resolution was applied.
    #[serde(with = "time::serde::rfc3339")]
    pub resolved_at: OffsetDateTime,
    /// What action was taken.
    pub resolution: ResolutionAction,
    /// Human-readable note.
    pub note: String,
}

/// Actions that can resolve a threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolutionAction {
    /// Quarantined file was restored.
    Restored,
    /// Quarantined file was permanently deleted.
    Deleted,
    /// Threat was acknowledged without action.
    Dismissed,
    /// Process was added to credential access allowlist.
    Allowlisted,
    /// MCP policy rules were updated.
    PolicyUpdated,
    /// Budget limits were adjusted.
    BudgetAdjusted,
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn threat_level_has_correct_ordering() {
        assert!(ThreatLevel::Info < ThreatLevel::Warning);
        assert!(ThreatLevel::Warning < ThreatLevel::Critical);
        assert!(ThreatLevel::Info < ThreatLevel::Critical);
    }

    #[test]
    fn threat_event_serialises_to_json_for_audit_log() {
        let event = ThreatEvent {
            timestamp: OffsetDateTime::now_utc(),
            level: ThreatLevel::Critical,
            category: ThreatCategory::PthInjection,
            description: "Executable .pth with base64".into(),
            source_path: PathBuf::from("/usr/lib/python3.12/site-packages/evil.pth"),
            creator_pid: Some(12345),
            creator_exe: Some(PathBuf::from("/usr/bin/python3.12")),
            action_taken: Action::Quarantined,
        };
        let json = serde_json::to_string(&event).expect("serialisation should succeed");
        assert!(json.contains("PthInjection"));
        assert!(json.contains("Quarantined"));
    }

    #[test]
    fn threat_id_is_deterministic() {
        let ts = time::macros::datetime!(2025-06-15 12:00 UTC);
        let event = ThreatEvent {
            timestamp: ts,
            level: ThreatLevel::Critical,
            category: ThreatCategory::PthInjection,
            description: "test".into(),
            source_path: PathBuf::from("/tmp/evil.pth"),
            creator_pid: None,
            creator_exe: None,
            action_taken: Action::Quarantined,
        };
        let id1 = event.threat_id();
        let id2 = event.threat_id();
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 32);
    }

    #[test]
    fn historical_audit_ids_survive_rfc3339_round_trips() {
        for (timestamp, expected) in [
            ("2025-06-15T12:00:00Z", "4292874d1e9bc5970e2d82fa8cb7cb4b"),
            (
                "2025-06-15T12:00:00.120Z",
                "eed30f3a3e830ede03391794ba528a2c",
            ),
            (
                "2025-06-15T13:00:00.123400+01:00",
                "fe48b8f617486a8659b2f9147f7ad751",
            ),
            (
                "2025-06-15T12:00:00.123456700Z",
                "4f4791358f3de3a28dc50711fe5418be",
            ),
        ] {
            let event: ThreatEvent = serde_json::from_value(serde_json::json!({
                "timestamp": timestamp, "level": "Critical", "category": "PthInjection",
                "description": "test", "source_path": "/tmp/evil.pth",
                "action_taken": "Quarantined"
            }))
            .expect("historical audit event");
            assert_eq!(event.threat_id(), expected);
            let bytes = serde_json::to_vec(&event).expect("serialize");
            assert_eq!(
                serde_json::from_slice::<ThreatEvent>(&bytes)
                    .expect("reread")
                    .threat_id(),
                expected
            );
        }
    }

    #[test]
    fn threat_id_differs_for_different_events() {
        let ts = time::macros::datetime!(2025-06-15 12:00 UTC);
        let event_a = ThreatEvent {
            timestamp: ts,
            level: ThreatLevel::Critical,
            category: ThreatCategory::PthInjection,
            description: "a".into(),
            source_path: PathBuf::from("/tmp/evil.pth"),
            creator_pid: None,
            creator_exe: None,
            action_taken: Action::Quarantined,
        };
        let event_b = ThreatEvent {
            timestamp: ts,
            level: ThreatLevel::Warning,
            category: ThreatCategory::CredentialAccess,
            description: "b".into(),
            source_path: PathBuf::from("/home/user/.ssh/id_rsa"),
            creator_pid: None,
            creator_exe: None,
            action_taken: Action::Alerted,
        };
        assert_ne!(event_a.threat_id(), event_b.threat_id());
    }

    #[test]
    fn threat_resolution_serialises_roundtrip() {
        let resolution = ThreatResolution {
            threat_id: "abcdef012345".to_string(),
            resolved_at: OffsetDateTime::now_utc(),
            resolution: ResolutionAction::Restored,
            note: "File verified safe by developer".to_string(),
        };
        let json = serde_json::to_string(&resolution).expect("serialise");
        let roundtripped: ThreatResolution = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(roundtripped.threat_id, "abcdef012345");
        assert_eq!(roundtripped.resolution, ResolutionAction::Restored);
        assert_eq!(roundtripped.note, "File verified safe by developer");
    }

    #[test]
    fn new_threat_categories_serialise() {
        // McpViolation
        let json =
            serde_json::to_string(&ThreatCategory::McpViolation).expect("serialise McpViolation");
        assert_eq!(json, "\"McpViolation\"");
        let roundtripped: ThreatCategory =
            serde_json::from_str(&json).expect("deserialise McpViolation");
        assert_eq!(roundtripped, ThreatCategory::McpViolation);

        // BudgetOverrun
        let json =
            serde_json::to_string(&ThreatCategory::BudgetOverrun).expect("serialise BudgetOverrun");
        assert_eq!(json, "\"BudgetOverrun\"");
        let roundtripped: ThreatCategory =
            serde_json::from_str(&json).expect("deserialise BudgetOverrun");
        assert_eq!(roundtripped, ThreatCategory::BudgetOverrun);

        // NpmLifecycleAttack
        let json = serde_json::to_string(&ThreatCategory::NpmLifecycleAttack)
            .expect("serialise NpmLifecycleAttack");
        assert_eq!(json, "\"NpmLifecycleAttack\"");
        let roundtripped: ThreatCategory =
            serde_json::from_str(&json).expect("deserialise NpmLifecycleAttack");
        assert_eq!(roundtripped, ThreatCategory::NpmLifecycleAttack);

        // DataExfiltration
        let json = serde_json::to_string(&ThreatCategory::DataExfiltration)
            .expect("serialise DataExfiltration");
        assert_eq!(json, "\"DataExfiltration\"");
        let roundtripped: ThreatCategory =
            serde_json::from_str(&json).expect("deserialise DataExfiltration");
        assert_eq!(roundtripped, ThreatCategory::DataExfiltration);
    }
}

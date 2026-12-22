use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Canonical labels applied to every shadow clone for routing, isolation, and orphan sweeping.
pub const LABEL_SHADE_ROLE: &str = "shade.role";
pub const LABEL_SHADE_ROLE_SHADOW: &str = "shadow";
pub const LABEL_SHADE_PARENT: &str = "shade.parent";
pub const LABEL_SHADE_CASE: &str = "shade.case";
/// Set by whoever forks a machine from a `Point`, so shade can compare it with its siblings.
pub const LABEL_SHADE_POINT: &str = "shade.point";

/// The `Point` a machine was forked from. Virtax's own field names the `Point` a machine starts from
/// next, so it is empty once the machine runs, and the label is the only record.
pub fn source_point_id(
    labels: &BTreeMap<String, String>,
    starts_from: Option<String>,
) -> Option<String> {
    labels.get(LABEL_SHADE_POINT).cloned().or(starts_from)
}

/// Five target classification classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatClass {
    Benign,
    Cryptominer,
    NetScanner,
    C2Beacon,
    DataExfil,
}

impl ThreatClass {
    pub const ALL: [ThreatClass; 5] = [
        ThreatClass::Benign,
        ThreatClass::Cryptominer,
        ThreatClass::NetScanner,
        ThreatClass::C2Beacon,
        ThreatClass::DataExfil,
    ];

    pub fn index(self) -> usize {
        match self {
            ThreatClass::Benign => 0,
            ThreatClass::Cryptominer => 1,
            ThreatClass::NetScanner => 2,
            ThreatClass::C2Beacon => 3,
            ThreatClass::DataExfil => 4,
        }
    }

    pub fn from_index(idx: usize) -> Option<Self> {
        Self::ALL.get(idx).copied()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ThreatClass::Benign => "benign",
            ThreatClass::Cryptominer => "cryptominer",
            ThreatClass::NetScanner => "net_scanner",
            ThreatClass::C2Beacon => "c2_beacon",
            ThreatClass::DataExfil => "data_exfil",
        }
    }

    pub fn is_abuse(self) -> bool {
        !matches!(self, ThreatClass::Benign)
    }
}

impl std::fmt::Display for ThreatClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ThreatClass {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "benign" => Ok(Self::Benign),
            "cryptominer" => Ok(Self::Cryptominer),
            "net_scanner" => Ok(Self::NetScanner),
            "c2_beacon" => Ok(Self::C2Beacon),
            "data_exfil" => Ok(Self::DataExfil),
            other => Err(format!("unknown threat class: {other}")),
        }
    }
}

/// Risk tier for each tracked production VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    Green,
    Amber,
    Verifying,
    Red,
    Contained,
}

impl RiskTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Green => "GREEN",
            Self::Amber => "AMBER",
            Self::Verifying => "VERIFYING",
            Self::Red => "RED",
            Self::Contained => "CONTAINED",
        }
    }
}

impl std::fmt::Display for RiskTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Graduated enforcement policy modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Observe,
    ShadowVerify,
    AutoContain,
}

impl PolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::ShadowVerify => "shadow_verify",
            Self::AutoContain => "auto_contain",
        }
    }
}

impl std::str::FromStr for PolicyMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "observe" => Ok(Self::Observe),
            "shadow_verify" => Ok(Self::ShadowVerify),
            "auto_contain" => Ok(Self::AutoContain),
            other => Err(format!(
                "invalid policy mode '{other}'; expected observe|shadow_verify|auto_contain"
            )),
        }
    }
}

/// Single network interface attached to a tracked Virtax VM (supports multi-NIC VMs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackedNic {
    pub net_name: String,
    pub tap_ifname: String,
    pub tap_ifindex: u32,
    pub guest_ip: Option<IpAddr>,
}

/// Authoritative host-to-Virtax VM tracking entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedVm {
    pub machine_id: String,
    pub name: String,
    pub worker: String,
    pub labels: BTreeMap<String, String>,
    pub source_point_id: Option<String>,
    pub is_shadow_clone: bool,
    pub shadow_parent_id: Option<String>,
    pub shadow_case_id: Option<String>,
    pub vmm_pid: u32,
    pub vcpu_count: u32,
    pub cgroup_path: PathBuf,
    pub tap_ifname: String,
    pub tap_ifindex: u32,
    pub guest_ip: Option<IpAddr>,
    /// All attached NICs on this VM (eth0, eth1, ...). Always includes primary NIC when present.
    #[serde(default)]
    pub nics: Vec<TrackedNic>,
}

/// Per-head and fused probability scores from the Two-Head Fusion classifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoHeadScores {
    pub p_net: [f64; 5],
    pub p_host: [f64; 5],
    pub p_fused: [f64; 5],
    pub predicted_class: ThreatClass,
    pub confidence: f64,
    pub max_abuse_prob: f64,
    pub head_disagreement: f64,
    pub anomaly_score: f64,
    pub template_drift_score: f64,
    pub pmu_used: bool,
}

/// Single feature attribution entry for explainability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureAttribution {
    pub feature: String,
    pub value: f64,
    pub baseline_mean: f64,
    pub z_score: f64,
    pub contribution: f64,
    pub head: String,
}

/// Structured alert emitted when a VM crosses risk thresholds or is verified/contained.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: String,
    pub machine_id: String,
    pub machine_name: String,
    pub timestamp: DateTime<Utc>,
    pub risk_tier: RiskTier,
    pub predicted_class: ThreatClass,
    pub confidence: f64,
    pub head_disagreement: f64,
    pub anomaly_score: f64,
    pub template_drift_score: f64,
    pub top_attributions: Vec<FeatureAttribution>,
    pub message: String,
}

/// Shadow-Fork verification lifecycle phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShadowPhase {
    Triggered,
    CapturePoint,
    BootShadow,
    Observe,
    Verdict,
    Cleanup,
    Completed,
    Failed,
}

/// Final verdict of a Shadow-Fork verification case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShadowVerdict {
    Pending,
    ConfirmedAbuse,
    FalsePositiveCleared,
    Aborted,
}

/// Complete record of a Shadow-Fork verification case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowCase {
    pub case_id: String,
    pub machine_id: String,
    pub machine_name: String,
    pub worker: String,
    pub triggered_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub trigger_reason: String,
    pub suspected_class: ThreatClass,
    pub trigger_confidence: f64,
    pub phase: ShadowPhase,
    pub verdict: ShadowVerdict,
    pub point_id: Option<String>,
    pub forensic_point_retained: bool,
    pub shadow_machine_id: Option<String>,
    pub capture_latency_ms: Option<u64>,
    pub boot_latency_ms: Option<u64>,
    pub observe_duration_sec: u64,
    pub sinkhole_dns_queries: u64,
    pub sinkhole_tcp_syns: u64,
    #[serde(default)]
    pub sinkhole_tcp_handshakes: u64,
    pub sinkhole_unique_ports: u64,
    pub sinkhole_bytes_attempted: u64,
    pub shadow_cpu_mean: Option<f64>,
    pub shadow_hlt_ratio: Option<f64>,
    #[serde(default)]
    pub shadow_host_miner_prob: Option<f64>,
    #[serde(default)]
    pub early_exit_sec: Option<u64>,
    pub containment_applied: bool,
    pub verdict_details: Option<String>,
    pub trigger_attributions: Vec<FeatureAttribution>,
}

/// Origin of a `SinkholeEvent` so `ShadowTelemetrySample` never double-counts packets
/// observed by both pre-egress TCX and transparent `shade-sinkhole`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkholeEventSource {
    #[default]
    TransparentSinkhole,
    PreEgressTcx,
}

/// Event emitted by `shade-sinkhole` or pre-egress shadow TCX observation (zero L7 payloads).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkholeEvent {
    pub timestamp: DateTime<Utc>,
    pub shadow_machine_id: Option<String>,
    pub shadow_ip: String,
    pub kind: SinkholeEventKind,
    pub dst_port: u16,
    pub dst_ip_hash: u64,
    pub handshake_completed: bool,
    pub bytes_count: u64,
    pub rcode: Option<u8>,
    #[serde(default)]
    pub source: SinkholeEventSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkholeEventKind {
    DnsQuery,
    TcpSyn,
    TcpHandshake,
    TcpDataAttempt,
    UdpAttempt,
}

/// Portable, serializable representation of Virtax egress rules for snapshotting and restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EgressPolicy {
    Everything,
    Nothing,
    Rules { rules: Vec<EgressRuleSpec> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRuleSpec {
    pub allow: bool,
    pub to_cidr: String,
    pub protocol: Option<EgressProtocol>,
    pub ports: Vec<PortRangeSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressProtocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRangeSpec {
    pub from: u16,
    pub to: u16,
}

/// Snapshot of a VM's pre-containment Virtax egress rules stored in SQLite for 1-click restoration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressSnapshot {
    pub machine_id: String,
    pub net_name: String,
    pub prior_policy: EgressPolicy,
    pub contained_policy: EgressPolicy,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub egress_diff: Option<String>,
    pub forensic_point_id: Option<String>,
    pub case_id: Option<String>,
    pub contained_at: DateTime<Utc>,
    pub restored_at: Option<DateTime<Utc>>,
}

/// Structural zero-inspection privacy counters exposed in API & UI.
/// Guest RAM, Guest Disk, and L7 Payload byte counters are compile-time constants (0)
/// reflecting the complete absence of code paths capable of reading them.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyCounters {
    pub guest_ram_bytes_read: u64,
    pub guest_disk_bytes_read: u64,
    pub l7_payload_bytes_read: u64,
    pub in_guest_exec_calls: u64,
    pub l3_l4_headers_observed: u64,
    pub kvm_exits_counted: u64,
    pub feature_windows_processed: u64,
}

impl PrivacyCounters {
    pub const fn new(
        l3_l4_headers_observed: u64,
        kvm_exits_counted: u64,
        feature_windows_processed: u64,
    ) -> Self {
        Self {
            guest_ram_bytes_read: 0,
            guest_disk_bytes_read: 0,
            l7_payload_bytes_read: 0,
            in_guest_exec_calls: 0,
            l3_l4_headers_observed,
            kvm_exits_counted,
            feature_windows_processed,
        }
    }
}

/// Audit log entry for every operator or automated security action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub machine_id: Option<String>,
    pub case_id: Option<String>,
    pub details: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_point_prefers_the_label_over_virtax() {
        let mut labels = BTreeMap::new();
        assert_eq!(source_point_id(&labels, None), None);
        assert_eq!(
            source_point_id(&labels, Some("pnt_next".into())).as_deref(),
            Some("pnt_next")
        );
        labels.insert(LABEL_SHADE_POINT.into(), "pnt_template".into());
        assert_eq!(
            source_point_id(&labels, Some("pnt_next".into())).as_deref(),
            Some("pnt_template")
        );
    }
}

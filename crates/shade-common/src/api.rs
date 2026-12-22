use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::features::FeatureVector;
use crate::models::{
    AlertRecord, AuditEntry, EgressPolicy, FeatureAttribution, PolicyMode, PrivacyCounters,
    RiskTier, ShadowCase, SinkholeEvent, ThreatClass, TwoHeadScores,
};

/// Feature window batch sent from `shade-agent` to `shade-controller` every 5 seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureIngestBatch {
    pub worker_id: String,
    pub timestamp: DateTime<Utc>,
    pub pmu_available: bool,
    pub host_free_ram_ratio: f64,
    pub headers_observed_delta: u64,
    pub kvm_exits_delta: u64,
    pub windows: Vec<VmFeatureWindow>,
    pub shadow_attempts: Vec<SinkholeEvent>,
}

/// Single VM's 10-second feature window reported by `shade-agent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmFeatureWindow {
    pub machine_id: String,
    pub machine_name: String,
    pub labels: BTreeMap<String, String>,
    pub source_point_id: Option<String>,
    pub is_shadow_clone: bool,
    pub shadow_parent_id: Option<String>,
    pub shadow_case_id: Option<String>,
    pub guest_ip: Option<String>,
    pub tap_ifname: String,
    pub vmm_pid: u32,
    pub vcpu_count: u32,
    pub timestamp: DateTime<Utc>,
    pub pmu_available: bool,
    pub features: FeatureVector,
}

/// Batch of events posted by `shade-sinkhole` to `shade-controller`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkholeIngestBatch {
    pub sinkhole_id: String,
    pub events: Vec<SinkholeEvent>,
}

/// Summary status response for `/api/v1/status` and `shade-ctl status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusResponse {
    pub status: String,
    pub policy_mode: PolicyMode,
    pub label_policies: BTreeMap<String, PolicyMode>,
    pub tracked_machines: usize,
    pub active_shadow_forks: usize,
    pub max_concurrent_shadows: usize,
    pub contained_machines: usize,
    pub pmu_mode: String,
    #[serde(default)]
    pub auth_enabled: bool,
    #[serde(default)]
    pub transparent_sinkhole_cidr: Option<String>,
    pub privacy: PrivacyCounters,
    pub uptime_sec: u64,
}

/// Machine status view for `/api/v1/machines` and UI Risk Matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineView {
    pub machine_id: String,
    pub name: String,
    pub worker: String,
    pub labels: BTreeMap<String, String>,
    pub source_point_id: Option<String>,
    pub guest_ip: Option<String>,
    pub risk_tier: RiskTier,
    pub predicted_class: ThreatClass,
    pub confidence: f64,
    pub scores: Option<TwoHeadScores>,
    pub top_attributions: Vec<FeatureAttribution>,
    pub latest_features: Option<FeatureVector>,
    pub baseline_means: Option<BTreeMap<String, f64>>,
    pub cpu_sparkline: Vec<f64>,
    pub net_sparkline: Vec<f64>,
    pub is_contained: bool,
    #[serde(default)]
    pub containment_diff: Option<String>,
    pub forensic_point_id: Option<String>,
    pub active_case_id: Option<String>,
    pub last_seen: DateTime<Utc>,
}

/// Self-audit verification report returned by `GET /api/v1/verify` and `shade-ctl verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked_at: DateTime<Utc>,
    pub inference_latency_us: f64,
    pub feature_schema: String,
    pub checks: Vec<VerifyCheck>,
}

/// Request to update global or label-scoped policy mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePolicyRequest {
    pub mode: PolicyMode,
    #[serde(default)]
    pub label_selector: Option<String>,
}

/// Request to contain a machine with an optional custom egress policy.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContainRequest {
    pub reason: Option<String>,
    pub egress_policy: Option<EgressPolicy>,
    pub forensic_point_id: Option<String>,
}

/// Response for manual fork trigger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkTriggerResponse {
    pub case_id: String,
    pub machine_id: String,
    pub status: String,
}

/// Real-time SSE event envelope streamed on `/api/v1/stream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum StreamEvent {
    Status(ClusterStatusResponse),
    MachineUpdated(Box<MachineView>),
    CaseUpdated(Box<ShadowCase>),
    Alert(Box<AlertRecord>),
    Audit(Box<AuditEntry>),
}

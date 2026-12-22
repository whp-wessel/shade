use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use shade_common::{
    AlertRecord, AuditEntry, ClusterStatusResponse, FeatureIngestBatch, MachineView, PolicyMode,
    PrivacyCounters, RiskTier, ShadowCase, ShadowVerdict, SinkholeIngestBatch, StreamEvent,
    ThreatClass, VmFeatureWindow,
};
use shade_core::classifier::TwoHeadClassifier;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::containment::{ContainmentEngine, combine_egress_diffs};
use crate::db::ShadeDb;
use crate::shadow::ShadowOrchestrator;
use crate::virtax::VirtaxClient;

struct TrackedMachineState {
    view: MachineView,
    cpu_hist: VecDeque<f64>,
    net_hist: VecDeque<f64>,
}

/// Per-worker agent heartbeat metadata for live `shade-ctl verify` health checks.
#[derive(Debug, Clone)]
pub struct WorkerHeartbeat {
    pub last_seen: DateTime<Utc>,
    pub tracked_vms: usize,
    pub pmu_available: bool,
}

#[derive(Debug, Clone)]
struct ActiveContainmentInfo {
    forensic_point_id: Option<String>,
    egress_diff: Option<String>,
}

/// Shared runtime state for `shade-controller`.
/// Uses non-poisoning `parking_lot::Mutex`, async `spawn_blocking` SQLite calls,
/// an in-memory active-containment cache hydrated at startup, and a background dead-VM TTL reaper
/// so controller memory stays O(live VMs).
#[derive(Clone)]
pub struct AppState {
    pub db: ShadeDb,
    pub virtax: Arc<dyn VirtaxClient>,
    pub classifier: Arc<Mutex<TwoHeadClassifier>>,
    pub orchestrator: ShadowOrchestrator,
    pub containment: ContainmentEngine,
    pub stream_tx: broadcast::Sender<StreamEvent>,
    pub auth_enabled: bool,
    machines: Arc<Mutex<HashMap<String, TrackedMachineState>>>,
    contained_cache: Arc<Mutex<HashMap<String, ActiveContainmentInfo>>>,
    worker_heartbeats: Arc<Mutex<HashMap<String, WorkerHeartbeat>>>,
    policies: Arc<Mutex<(PolicyMode, BTreeMap<String, PolicyMode>)>>,
    pmu_mode: Arc<Mutex<String>>,
    headers_observed: Arc<AtomicU64>,
    kvm_exits_counted: Arc<AtomicU64>,
    windows_processed: Arc<AtomicU64>,
    started_at: Instant,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: ShadeDb,
        virtax: Arc<dyn VirtaxClient>,
        classifier: Arc<Mutex<TwoHeadClassifier>>,
        orchestrator: ShadowOrchestrator,
        containment: ContainmentEngine,
        stream_tx: broadcast::Sender<StreamEvent>,
        initial_policy: PolicyMode,
        auth_enabled: bool,
    ) -> Self {
        let (db_global, db_scoped) = db.load_policies().unwrap_or((None, BTreeMap::new()));
        // Only write `initial_policy` when `"global"` has never been persisted in SQLite.
        // Preserves an operator's explicit `ShadowVerify` policy across `--policy auto_contain` restarts!
        let global = match db_global {
            Some(persisted) => persisted,
            None => {
                let _ = db.set_policy("global", initial_policy);
                initial_policy
            }
        };
        let mut initial_contained: HashMap<String, ActiveContainmentInfo> = HashMap::new();
        if let Ok(snaps) = db.list_all_active_egress_snapshots() {
            let mut by_mid: HashMap<String, Vec<shade_common::EgressSnapshot>> = HashMap::new();
            for s in snaps {
                by_mid.entry(s.machine_id.clone()).or_default().push(s);
            }
            for (mid, list) in by_mid {
                let diff = combine_egress_diffs(&list);
                let pt = list.iter().find_map(|s| s.forensic_point_id.clone());
                initial_contained.insert(
                    mid,
                    ActiveContainmentInfo {
                        forensic_point_id: pt,
                        egress_diff: diff,
                    },
                );
            }
        }
        Self {
            db,
            virtax,
            classifier,
            orchestrator,
            containment,
            stream_tx,
            auth_enabled,
            machines: Arc::new(Mutex::new(HashMap::new())),
            contained_cache: Arc::new(Mutex::new(initial_contained)),
            worker_heartbeats: Arc::new(Mutex::new(HashMap::new())),
            policies: Arc::new(Mutex::new((global, db_scoped))),
            pmu_mode: Arc::new(Mutex::new("probing".into())),
            headers_observed: Arc::new(AtomicU64::new(0)),
            kvm_exits_counted: Arc::new(AtomicU64::new(0)),
            windows_processed: Arc::new(AtomicU64::new(0)),
            started_at: Instant::now(),
        }
    }

    pub fn worker_heartbeats(&self) -> HashMap<String, WorkerHeartbeat> {
        self.worker_heartbeats.lock().clone()
    }

    /// Background TTL reaper: prunes vanished/stopped VMs unseen for `> max_stale_sec`
    /// (never pruning contained or actively verifying VMs) and trims classifier hysteresis.
    pub fn spawn_dead_vm_reaper(&self, max_stale_sec: i64) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            loop {
                ticker.tick().await;
                let pruned = state.prune_stale_machines(max_stale_sec);
                if pruned > 0 {
                    tracing::info!(
                        pruned,
                        max_stale_sec,
                        "pruned stale/destroyed VMs from state"
                    );
                    let _ = state
                        .stream_tx
                        .send(StreamEvent::Status(state.cluster_status()));
                }
            }
        })
    }

    pub fn prune_stale_machines(&self, max_stale_sec: i64) -> usize {
        let now = Utc::now();
        let (pruned, live_ids, live_points): (usize, HashSet<String>, HashSet<String>) = {
            let mut map = self.machines.lock();
            let before = map.len();
            map.retain(|_, m| {
                if m.view.is_contained || m.view.active_case_id.is_some() {
                    return true;
                }
                (now - m.view.last_seen).num_seconds() <= max_stale_sec
            });
            let ids = map.keys().cloned().collect();
            let pts = map
                .values()
                .filter_map(|m| m.view.source_point_id.clone())
                .collect();
            (before.saturating_sub(map.len()), ids, pts)
        };
        self.orchestrator.guardrails().prune_expired();
        if pruned > 0 {
            let mut clf = self.classifier.lock();
            clf.prune_hysteresis(&live_ids);
            clf.prune_points(&live_points);
        }
        pruned
    }

    pub fn privacy_counters(&self) -> PrivacyCounters {
        PrivacyCounters::new(
            self.headers_observed.load(Ordering::Relaxed),
            self.kvm_exits_counted.load(Ordering::Relaxed),
            self.windows_processed.load(Ordering::Relaxed),
        )
    }

    pub fn cluster_status(&self) -> ClusterStatusResponse {
        let (policy_mode, label_policies) = self.policies.lock().clone();
        let tracked_machines = self.machines.lock().len();
        let contained_machines = self.contained_cache.lock().len();
        let pmu_mode = self.pmu_mode.lock().clone();

        ClusterStatusResponse {
            status: "healthy".into(),
            policy_mode,
            label_policies,
            tracked_machines,
            active_shadow_forks: self.orchestrator.guardrails().active_shadow_count(),
            max_concurrent_shadows: self
                .orchestrator
                .guardrails()
                .config()
                .max_concurrent_shadows_per_worker,
            contained_machines,
            pmu_mode,
            auth_enabled: self.auth_enabled,
            transparent_sinkhole_cidr: self.orchestrator.sinkhole_cidr().map(String::from),
            privacy: self.privacy_counters(),
            uptime_sec: self.started_at.elapsed().as_secs(),
        }
    }

    pub fn list_machines(&self) -> Vec<MachineView> {
        let mut out: Vec<MachineView> = self
            .machines
            .lock()
            .values()
            .map(|m| m.view.clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn get_machine_view(&self, id: &str) -> Option<MachineView> {
        self.machines.lock().get(id).map(|m| m.view.clone())
    }

    pub async fn set_policy(&self, mode: PolicyMode, label_selector: Option<String>) {
        let scope = label_selector
            .clone()
            .unwrap_or_else(|| "global".to_string());
        let _ = self.db.set_policy_async(scope.clone(), mode).await;
        {
            let mut p = self.policies.lock();
            if let Some(sel) = label_selector {
                p.1.insert(sel, mode);
            } else {
                p.0 = mode;
            }
        }
        let audit = AuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: "operator".into(),
            action: "policy_updated".into(),
            machine_id: None,
            case_id: None,
            details: serde_json::json!({ "scope": scope, "mode": mode }),
        };
        let _ = self.db.insert_audit_async(audit.clone()).await;
        let _ = self.stream_tx.send(StreamEvent::Audit(Box::new(audit)));
        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
    }

    /// Process a 5s telemetry batch from `shade-agent`.
    pub async fn ingest_features(&self, batch: FeatureIngestBatch) {
        self.headers_observed
            .fetch_add(batch.headers_observed_delta, Ordering::Relaxed);
        self.kvm_exits_counted
            .fetch_add(batch.kvm_exits_delta, Ordering::Relaxed);
        self.orchestrator
            .guardrails()
            .update_host_free_ram_ratio(&batch.worker_id, batch.host_free_ram_ratio);

        {
            let mut pm = self.pmu_mode.lock();
            *pm = if batch.pmu_available {
                "pmu_enabled".into()
            } else {
                "nopmu_fallback".into()
            };
        }
        {
            self.worker_heartbeats.lock().insert(
                batch.worker_id.clone(),
                WorkerHeartbeat {
                    last_seen: Utc::now(),
                    tracked_vms: batch.windows.len(),
                    pmu_available: batch.pmu_available,
                },
            );
        }

        // 1. Forward pre-egress TCX shadow attempt events as a single async batch
        if !batch.shadow_attempts.is_empty() {
            self.orchestrator
                .record_sinkhole_events_batch(&batch.shadow_attempts);
        }

        // 2. Process each VM feature window
        for win in batch.windows {
            self.windows_processed.fetch_add(1, Ordering::Relaxed);

            // Route shadow clone telemetry strictly to Shadow-Fork Verification Engine
            if win.is_shadow_clone {
                self.orchestrator.record_shadow_features(
                    &win.machine_id,
                    win.pmu_available,
                    &win.features,
                );
                continue;
            }

            self.process_production_window(&batch.worker_id, win).await;
        }

        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
    }

    pub fn ingest_sinkhole(&self, batch: SinkholeIngestBatch) {
        self.orchestrator
            .record_sinkhole_events_batch(&batch.events);
    }

    async fn process_production_window(&self, worker_id: &str, win: VmFeatureWindow) {
        let eval = {
            let mut clf = self.classifier.lock();
            clf.evaluate(
                &win.machine_id,
                win.source_point_id.as_deref(),
                win.pmu_available,
                &win.features,
            )
        };

        let cached_cont = self.contained_cache.lock().get(&win.machine_id).cloned();
        let is_contained = cached_cont.is_some();
        let combined_diff = cached_cont.as_ref().and_then(|c| c.egress_diff.clone());
        let forensic_pt = cached_cont
            .as_ref()
            .and_then(|c| c.forensic_point_id.clone());

        let (view, should_trigger_fork, prev_tier) = {
            let mut map = self.machines.lock();
            let entry = map
                .entry(win.machine_id.clone())
                .or_insert_with(|| TrackedMachineState {
                    view: MachineView {
                        machine_id: win.machine_id.clone(),
                        name: win.machine_name.clone(),
                        worker: worker_id.to_string(),
                        labels: win.labels.clone(),
                        source_point_id: win.source_point_id.clone(),
                        guest_ip: win.guest_ip.clone(),
                        risk_tier: RiskTier::Green,
                        predicted_class: ThreatClass::Benign,
                        confidence: 1.0,
                        scores: None,
                        top_attributions: vec![],
                        latest_features: None,
                        baseline_means: None,
                        cpu_sparkline: vec![],
                        net_sparkline: vec![],
                        is_contained,
                        containment_diff: combined_diff.clone(),
                        forensic_point_id: forensic_pt.clone(),
                        active_case_id: None,
                        last_seen: win.timestamp,
                    },
                    cpu_hist: VecDeque::with_capacity(30),
                    net_hist: VecDeque::with_capacity(30),
                });

            let prev_tier = entry.view.risk_tier;
            entry
                .cpu_hist
                .push_back((win.features.cpu_util_mean_10s * 100.0).min(100.0));
            if entry.cpu_hist.len() > 24 {
                entry.cpu_hist.pop_front();
            }
            entry
                .net_hist
                .push_back(win.features.net_egress_bps / 1024.0);
            if entry.net_hist.len() > 24 {
                entry.net_hist.pop_front();
            }

            let effective_tier = if is_contained {
                RiskTier::Contained
            } else if entry.view.active_case_id.is_some() {
                RiskTier::Verifying
            } else {
                eval.risk_tier
            };

            entry.view.name = win.machine_name.clone();
            entry.view.worker = worker_id.to_string();
            entry.view.labels = win.labels.clone();
            entry.view.source_point_id = win.source_point_id.clone();
            entry.view.guest_ip = win.guest_ip.clone();
            entry.view.risk_tier = effective_tier;
            entry.view.predicted_class = eval.scores.predicted_class;
            entry.view.confidence = eval.scores.confidence;
            entry.view.scores = Some(eval.scores.clone());
            entry.view.top_attributions = eval.top_attributions.clone();
            entry.view.latest_features = Some(win.features.clone());
            entry.view.baseline_means = Some(eval.baseline_means.clone());
            entry.view.cpu_sparkline = entry.cpu_hist.iter().copied().collect();
            entry.view.net_sparkline = entry.net_hist.iter().copied().collect();
            entry.view.is_contained = is_contained;
            if is_contained {
                entry.view.containment_diff = combined_diff;
                if forensic_pt.is_some() {
                    entry.view.forensic_point_id = forensic_pt;
                }
            }
            entry.view.last_seen = win.timestamp;

            let can_fork =
                eval.trigger_shadow_fork && !is_contained && entry.view.active_case_id.is_none();

            (entry.view.clone(), can_fork, prev_tier)
        };

        let _ = self
            .stream_tx
            .send(StreamEvent::MachineUpdated(Box::new(view.clone())));

        let escalated = (prev_tier == RiskTier::Green && eval.risk_tier != RiskTier::Green)
            || (prev_tier == RiskTier::Amber && eval.risk_tier == RiskTier::Red);
        if eval.trigger_shadow_fork && escalated && !is_contained {
            let alert = AlertRecord {
                id: Uuid::new_v4().to_string(),
                machine_id: win.machine_id.clone(),
                machine_name: win.machine_name.clone(),
                timestamp: Utc::now(),
                risk_tier: eval.risk_tier,
                predicted_class: eval.scores.predicted_class,
                confidence: eval.scores.confidence,
                head_disagreement: eval.scores.head_disagreement,
                anomaly_score: eval.scores.anomaly_score,
                template_drift_score: eval.scores.template_drift_score,
                top_attributions: eval.top_attributions.clone(),
                message: eval
                    .trigger_reason
                    .clone()
                    .unwrap_or_else(|| "Suspicious host/network signature".into()),
            };
            let _ = self.db.insert_alert_async(alert.clone()).await;
            let _ = self.stream_tx.send(StreamEvent::Alert(Box::new(alert)));
        }

        if !should_trigger_fork {
            return;
        }

        let effective_policy = {
            let (global, scoped) = self.policies.lock().clone();
            ContainmentEngine::resolve_policy(global, &scoped, &win.labels)
        };
        if effective_policy == PolicyMode::Observe {
            return;
        }

        let _ = self.trigger_shadow_fork_for_vm(
            &win.machine_id,
            eval.scores.predicted_class,
            eval.scores.max_abuse_prob,
            eval.trigger_reason
                .unwrap_or_else(|| "Two-Head Fusion threshold exceeded".into()),
            eval.top_attributions,
            false,
        );
    }

    pub fn trigger_shadow_fork_for_vm(
        &self,
        machine_id: &str,
        suspected: ThreatClass,
        confidence: f64,
        reason: String,
        attributions: Vec<shade_common::FeatureAttribution>,
        manual_override: bool,
    ) -> shade_common::Result<String> {
        let (name, worker, labels) = {
            let map = self.machines.lock();
            if let Some(m) = map.get(machine_id) {
                (
                    m.view.name.clone(),
                    m.view.worker.clone(),
                    m.view.labels.clone(),
                )
            } else {
                (machine_id.to_string(), "worker-0".into(), BTreeMap::new())
            }
        };

        let state_cb = self.clone();
        let mid_cb = machine_id.to_string();
        let labels_cb = labels.clone();

        let case_id = self.orchestrator.spawn_verification(
            machine_id.to_string(),
            name,
            worker,
            suspected,
            confidence,
            reason,
            attributions,
            manual_override,
            move |final_case| async move {
                state_cb
                    .handle_case_completed(mid_cb, labels_cb, final_case)
                    .await;
            },
        )?;

        {
            let mut map = self.machines.lock();
            if let Some(m) = map.get_mut(machine_id) {
                m.view.active_case_id = Some(case_id.clone());
                m.view.risk_tier = RiskTier::Verifying;
                let _ = self
                    .stream_tx
                    .send(StreamEvent::MachineUpdated(Box::new(m.view.clone())));
            }
        }
        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
        Ok(case_id)
    }

    async fn handle_case_completed(
        &self,
        machine_id: String,
        labels: BTreeMap<String, String>,
        mut final_case: ShadowCase,
    ) {
        let effective_policy = {
            let (global, scoped) = self.policies.lock().clone();
            ContainmentEngine::resolve_policy(global, &scoped, &labels)
        };

        let mut contained_now = false;
        let mut combined_diff: Option<String> = None;
        if final_case.verdict == ShadowVerdict::ConfirmedAbuse
            && effective_policy == PolicyMode::AutoContain
        {
            let reason = final_case
                .verdict_details
                .clone()
                .unwrap_or_else(|| "Confirmed abuse in Shadow-Fork quarantine".into());
            match self
                .containment
                .contain_machine(
                    &machine_id,
                    "shade-auto-contain",
                    &reason,
                    final_case.suspected_class,
                    None,
                    final_case.point_id.clone(),
                    Some(final_case.case_id.clone()),
                )
                .await
            {
                Ok(snaps) => {
                    contained_now = true;
                    combined_diff = combine_egress_diffs(&snaps);
                    final_case.containment_applied = true;
                    let _ = self.db.upsert_case_async(final_case.clone()).await;
                    let _ = self
                        .stream_tx
                        .send(StreamEvent::CaseUpdated(Box::new(final_case.clone())));
                }
                Err(err) => {
                    tracing::error!(machine_id = %machine_id, error = %err, "auto_contain failed");
                }
            }
        }

        if final_case.verdict == ShadowVerdict::FalsePositiveCleared {
            self.classifier.lock().clear_hysteresis(&machine_id);
        }

        {
            if contained_now {
                self.contained_cache.lock().insert(
                    machine_id.clone(),
                    ActiveContainmentInfo {
                        forensic_point_id: final_case.point_id.clone(),
                        egress_diff: combined_diff.clone(),
                    },
                );
            }
            let mut map = self.machines.lock();
            if let Some(m) = map.get_mut(&machine_id) {
                m.view.active_case_id = None;
                if contained_now {
                    m.view.is_contained = true;
                    m.view.risk_tier = RiskTier::Contained;
                    m.view.forensic_point_id = final_case.point_id.clone();
                    m.view.containment_diff = combined_diff;
                } else if final_case.verdict == ShadowVerdict::ConfirmedAbuse {
                    m.view.risk_tier = RiskTier::Red;
                    m.view.forensic_point_id = final_case.point_id.clone();
                } else {
                    m.view.risk_tier = RiskTier::Green;
                }
                let _ = self
                    .stream_tx
                    .send(StreamEvent::MachineUpdated(Box::new(m.view.clone())));
            }
        }
        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
    }

    pub fn mark_machine_contained(
        &self,
        machine_id: &str,
        forensic_point: Option<String>,
        diff: Option<String>,
    ) {
        self.contained_cache.lock().insert(
            machine_id.to_string(),
            ActiveContainmentInfo {
                forensic_point_id: forensic_point.clone(),
                egress_diff: diff.clone(),
            },
        );
        {
            let mut map = self.machines.lock();
            if let Some(m) = map.get_mut(machine_id) {
                m.view.is_contained = true;
                m.view.risk_tier = RiskTier::Contained;
                if forensic_point.is_some() {
                    m.view.forensic_point_id = forensic_point;
                }
                m.view.containment_diff = diff;
                let _ = self
                    .stream_tx
                    .send(StreamEvent::MachineUpdated(Box::new(m.view.clone())));
            }
        }
        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
    }

    pub fn mark_machine_restored(&self, machine_id: &str) {
        self.contained_cache.lock().remove(machine_id);
        self.classifier.lock().clear_hysteresis(machine_id);
        {
            let mut map = self.machines.lock();
            if let Some(m) = map.get_mut(machine_id) {
                m.view.is_contained = false;
                m.view.containment_diff = None;
                m.view.risk_tier = RiskTier::Green;
                let _ = self
                    .stream_tx
                    .send(StreamEvent::MachineUpdated(Box::new(m.view.clone())));
            }
        }
        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chrono::Duration as ChronoDuration;
    use shade_common::FeatureVector;
    use shade_core::policy::ContainmentProfileConfig;

    use super::*;
    use crate::shadow::{GuardrailConfig, ShadowGuardrails};
    use crate::virtax::MockVirtaxClient;

    #[tokio::test]
    async fn dead_vm_reaper_prunes_stale_vms_and_hysteresis_but_keeps_contained() {
        let mock = Arc::new(MockVirtaxClient::new());
        let db = ShadeDb::open_in_memory().unwrap();
        let clf = Arc::new(Mutex::new(
            TwoHeadClassifier::load_from_dir(Path::new("/nonexistent")).unwrap(),
        ));
        let guard = ShadowGuardrails::new(GuardrailConfig::default());
        let orch = ShadowOrchestrator::new(
            mock.clone(),
            Arc::new(db.clone()),
            guard,
            clf.clone(),
            None,
            Arc::new(|_| {}),
        );
        let cont = ContainmentEngine::new(
            mock.clone(),
            db.clone(),
            ContainmentProfileConfig::default(),
            None,
        );
        let (tx, _) = broadcast::channel(32);
        let state = AppState::new(
            db,
            mock,
            clf.clone(),
            orch,
            cont,
            tx,
            PolicyMode::Observe,
            false,
        );

        let old_ts = Utc::now() - ChronoDuration::seconds(120);
        let batch = FeatureIngestBatch {
            worker_id: "worker-0".into(),
            timestamp: old_ts,
            pmu_available: false,
            host_free_ram_ratio: 0.8,
            headers_observed_delta: 0,
            kvm_exits_delta: 0,
            windows: vec![
                VmFeatureWindow {
                    machine_id: "mch_dead".into(),
                    machine_name: "dead-vm".into(),
                    labels: BTreeMap::new(),
                    source_point_id: None,
                    is_shadow_clone: false,
                    shadow_parent_id: None,
                    shadow_case_id: None,
                    guest_ip: None,
                    tap_ifname: "tap0".into(),
                    vmm_pid: 100,
                    vcpu_count: 1,
                    timestamp: old_ts,
                    pmu_available: false,
                    features: FeatureVector::default(),
                },
                VmFeatureWindow {
                    machine_id: "mch_contained".into(),
                    machine_name: "contained-vm".into(),
                    labels: BTreeMap::new(),
                    source_point_id: None,
                    is_shadow_clone: false,
                    shadow_parent_id: None,
                    shadow_case_id: None,
                    guest_ip: None,
                    tap_ifname: "tap1".into(),
                    vmm_pid: 101,
                    vcpu_count: 1,
                    timestamp: old_ts,
                    pmu_available: false,
                    features: FeatureVector::default(),
                },
            ],
            shadow_attempts: vec![],
        };
        state.ingest_features(batch).await;
        state.mark_machine_contained("mch_contained", None, None);
        assert_eq!(state.list_machines().len(), 2);

        let pruned = state.prune_stale_machines(60);
        assert_eq!(pruned, 1);
        assert_eq!(state.list_machines().len(), 1);
        assert_eq!(state.list_machines()[0].machine_id, "mch_contained");
        assert_eq!(clf.lock().tracked_hysteresis_len(), 1);
    }

    #[test]
    fn persisted_shadow_verify_policy_survives_restart_with_auto_contain_flag() {
        let mock = Arc::new(MockVirtaxClient::new());
        let db = ShadeDb::open_in_memory().unwrap();
        db.set_policy("global", PolicyMode::ShadowVerify).unwrap();

        let clf = Arc::new(Mutex::new(
            TwoHeadClassifier::load_from_dir(Path::new("/nonexistent")).unwrap(),
        ));
        let guard = ShadowGuardrails::new(GuardrailConfig::default());
        let orch = ShadowOrchestrator::new(
            mock.clone(),
            Arc::new(db.clone()),
            guard,
            clf.clone(),
            None,
            Arc::new(|_| {}),
        );
        let cont = ContainmentEngine::new(
            mock.clone(),
            db.clone(),
            ContainmentProfileConfig::default(),
            None,
        );
        let (tx, _) = broadcast::channel(8);
        // Restart with CLI default `--policy auto_contain`: MUST preserve persisted `shadow_verify`!
        let state = AppState::new(
            db,
            mock,
            clf,
            orch,
            cont,
            tx,
            PolicyMode::AutoContain,
            false,
        );
        assert_eq!(state.cluster_status().policy_mode, PolicyMode::ShadowVerify);
    }

    #[test]
    fn startup_hydrates_contained_count_and_restore_clears_hysteresis() {
        let mock = Arc::new(MockVirtaxClient::new());
        let db = ShadeDb::open_in_memory().unwrap();
        db.save_egress_snapshot(&shade_common::EgressSnapshot {
            machine_id: "mch_persisted".into(),
            net_name: "eth0".into(),
            prior_policy: shade_common::EgressPolicy::Everything,
            contained_policy: shade_common::EgressPolicy::Nothing,
            profile_name: Some("deny_all".into()),
            egress_diff: Some("eth0: allow -> deny".into()),
            forensic_point_id: Some("pnt_f".into()),
            case_id: Some("case_f".into()),
            contained_at: Utc::now(),
            restored_at: None,
        })
        .unwrap();

        let clf = Arc::new(Mutex::new(
            TwoHeadClassifier::load_from_dir(Path::new("/nonexistent")).unwrap(),
        ));
        // Build hysteresis for mch_persisted
        let scanner = FeatureVector {
            net_syn_ack_ratio: 20.0,
            net_unique_dst_ports_10s: 120.0,
            ..Default::default()
        };
        clf.lock().evaluate("mch_persisted", None, false, &scanner);
        assert_eq!(clf.lock().tracked_hysteresis_len(), 1);

        let guard = ShadowGuardrails::new(GuardrailConfig::default());
        let orch = ShadowOrchestrator::new(
            mock.clone(),
            Arc::new(db.clone()),
            guard,
            clf.clone(),
            None,
            Arc::new(|_| {}),
        );
        let cont = ContainmentEngine::new(
            mock.clone(),
            db.clone(),
            ContainmentProfileConfig::default(),
            None,
        );
        let (tx, mut rx) = broadcast::channel(16);
        let state = AppState::new(
            db,
            mock,
            clf.clone(),
            orch,
            cont,
            tx,
            PolicyMode::Observe,
            false,
        );
        assert_eq!(
            state.cluster_status().contained_machines,
            1,
            "startup must hydrate contained_machines count from SQLite"
        );

        state.mark_machine_restored("mch_persisted");
        assert_eq!(state.cluster_status().contained_machines, 0);
        assert_eq!(
            clf.lock().tracked_hysteresis_len(),
            0,
            "restore must clear classifier hysteresis"
        );
        assert!(
            matches!(rx.try_recv(), Ok(StreamEvent::Status(_))),
            "restore must broadcast Status over SSE"
        );
    }
}

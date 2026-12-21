use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::Utc;
use shade_common::{
    AlertRecord, AuditEntry, ClusterStatusResponse, FeatureIngestBatch, MachineView, PolicyMode,
    PrivacyCounters, RiskTier, ShadowCase, ShadowVerdict, SinkholeIngestBatch, StreamEvent,
    ThreatClass, VmFeatureWindow,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::classifier::TwoHeadClassifier;
use crate::containment::ContainmentEngine;
use crate::db::ShadeDb;
use crate::shadow::ShadowOrchestrator;
use crate::virtax::VirtaxClient;

struct TrackedMachineState {
    view: MachineView,
    cpu_hist: VecDeque<f64>,
    net_hist: VecDeque<f64>,
}

/// Shared runtime state for `shade-controller`.
#[derive(Clone)]
pub struct AppState {
    pub db: ShadeDb,
    pub virtax: Arc<dyn VirtaxClient>,
    pub classifier: Arc<Mutex<TwoHeadClassifier>>,
    pub orchestrator: ShadowOrchestrator,
    pub containment: ContainmentEngine,
    pub stream_tx: broadcast::Sender<StreamEvent>,
    machines: Arc<Mutex<HashMap<String, TrackedMachineState>>>,
    policies: Arc<Mutex<(PolicyMode, BTreeMap<String, PolicyMode>)>>,
    pmu_mode: Arc<Mutex<String>>,
    headers_observed: Arc<AtomicU64>,
    kvm_exits_counted: Arc<AtomicU64>,
    windows_processed: Arc<AtomicU64>,
    started_at: Instant,
}

impl AppState {
    pub fn new(
        db: ShadeDb,
        virtax: Arc<dyn VirtaxClient>,
        classifier: TwoHeadClassifier,
        orchestrator: ShadowOrchestrator,
        containment: ContainmentEngine,
        stream_tx: broadcast::Sender<StreamEvent>,
        initial_policy: PolicyMode,
    ) -> Self {
        let (db_global, db_scoped) = db
            .load_policies()
            .unwrap_or((initial_policy, BTreeMap::new()));
        // Prefer persisted DB policy if set; otherwise seed initial_policy
        let global = if db_scoped.is_empty() && db_global == PolicyMode::ShadowVerify {
            let _ = db.set_policy("global", initial_policy);
            initial_policy
        } else {
            db_global
        };
        Self {
            db,
            virtax,
            classifier: Arc::new(Mutex::new(classifier)),
            orchestrator,
            containment,
            stream_tx,
            machines: Arc::new(Mutex::new(HashMap::new())),
            policies: Arc::new(Mutex::new((global, db_scoped))),
            pmu_mode: Arc::new(Mutex::new("probing".into())),
            headers_observed: Arc::new(AtomicU64::new(0)),
            kvm_exits_counted: Arc::new(AtomicU64::new(0)),
            windows_processed: Arc::new(AtomicU64::new(0)),
            started_at: Instant::now(),
        }
    }

    pub fn privacy_counters(&self) -> PrivacyCounters {
        PrivacyCounters::new(
            self.headers_observed.load(Ordering::Relaxed),
            self.kvm_exits_counted.load(Ordering::Relaxed),
            self.windows_processed.load(Ordering::Relaxed),
        )
    }

    pub fn cluster_status(&self) -> ClusterStatusResponse {
        let (policy_mode, label_policies) = self.policies.lock().expect("policy lock").clone();
        let machines = self.machines.lock().expect("machines lock");
        let tracked_machines = machines.len();
        let contained_machines = machines.values().filter(|m| m.view.is_contained).count();
        let pmu_mode = self.pmu_mode.lock().expect("pmu lock").clone();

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
            privacy: self.privacy_counters(),
            uptime_sec: self.started_at.elapsed().as_secs(),
        }
    }

    pub fn list_machines(&self) -> Vec<MachineView> {
        let mut out: Vec<MachineView> = self
            .machines
            .lock()
            .expect("machines lock")
            .values()
            .map(|m| m.view.clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn get_machine_view(&self, id: &str) -> Option<MachineView> {
        self.machines
            .lock()
            .expect("machines lock")
            .get(id)
            .map(|m| m.view.clone())
    }

    pub fn set_policy(&self, mode: PolicyMode, label_selector: Option<String>) {
        let scope = label_selector
            .clone()
            .unwrap_or_else(|| "global".to_string());
        let _ = self.db.set_policy(&scope, mode);
        {
            let mut p = self.policies.lock().expect("policy lock");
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
        let _ = self.db.insert_audit(&audit);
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
            .update_host_free_ram_ratio(batch.host_free_ram_ratio);

        {
            let mut pm = self.pmu_mode.lock().expect("pmu lock");
            *pm = if batch.pmu_available {
                "pmu_enabled".into()
            } else {
                "nopmu_fallback".into()
            };
        }

        // 1. Forward pre-egress TCX shadow attempt events to ShadowOrchestrator
        for ev in &batch.shadow_attempts {
            self.orchestrator.record_sinkhole_event(ev);
        }

        // 2. Process each VM feature window
        for win in batch.windows {
            self.windows_processed.fetch_add(1, Ordering::Relaxed);

            // Crucial rule (spec.md 5.1A): route shadow clone telemetry to Shadow-Fork Verification Engine,
            // NEVER re-alerting on shadow clones recursively!
            if win.is_shadow_clone {
                self.orchestrator
                    .record_shadow_features(&win.machine_id, &win.features);
                continue;
            }

            self.process_production_window(&batch.worker_id, win).await;
        }

        let _ = self
            .stream_tx
            .send(StreamEvent::Status(self.cluster_status()));
    }

    pub fn ingest_sinkhole(&self, batch: SinkholeIngestBatch) {
        for ev in &batch.events {
            self.orchestrator.record_sinkhole_event(ev);
        }
    }

    async fn process_production_window(&self, worker_id: &str, win: VmFeatureWindow) {
        let eval = {
            let mut clf = self.classifier.lock().expect("classifier lock");
            clf.evaluate(
                &win.machine_id,
                win.source_point_id.as_deref(),
                win.pmu_available,
                &win.features,
            )
        };

        let active_snap = self
            .db
            .get_active_egress_snapshot(&win.machine_id)
            .ok()
            .flatten();
        let is_contained = active_snap.is_some();

        let (view, should_trigger_fork, prev_tier) = {
            let mut map = self.machines.lock().expect("machines lock");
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
                        forensic_point_id: active_snap
                            .as_ref()
                            .and_then(|s| s.forensic_point_id.clone()),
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
            if let Some(ref snap) = active_snap {
                entry.view.forensic_point_id = snap.forensic_point_id.clone();
            }
            entry.view.last_seen = win.timestamp;

            let can_fork =
                eval.trigger_shadow_fork && !is_contained && entry.view.active_case_id.is_none();

            (entry.view.clone(), can_fork, prev_tier)
        };

        let _ = self
            .stream_tx
            .send(StreamEvent::MachineUpdated(Box::new(view.clone())));

        // Emit AlertRecord when transitioning into AMBER or RED
        if eval.trigger_shadow_fork && prev_tier == RiskTier::Green && !is_contained {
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
            let _ = self.db.insert_alert(&alert);
            let _ = self.stream_tx.send(StreamEvent::Alert(Box::new(alert)));
        }

        if !should_trigger_fork {
            return;
        }

        let effective_policy = {
            let (global, scoped) = self.policies.lock().expect("policy lock").clone();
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
            let map = self.machines.lock().expect("machines lock");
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
            let mut map = self.machines.lock().expect("machines lock");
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
            let (global, scoped) = self.policies.lock().expect("policy lock").clone();
            ContainmentEngine::resolve_policy(global, &scoped, &labels)
        };

        let mut contained_now = false;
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
                    None,
                    final_case.point_id.clone(),
                    Some(final_case.case_id.clone()),
                )
                .await
            {
                Ok(_) => {
                    contained_now = true;
                    final_case.containment_applied = true;
                    let _ = self.db.upsert_case(&final_case);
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
            self.classifier
                .lock()
                .expect("classifier lock")
                .clear_hysteresis(&machine_id);
        }

        {
            let mut map = self.machines.lock().expect("machines lock");
            if let Some(m) = map.get_mut(&machine_id) {
                m.view.active_case_id = None;
                if contained_now {
                    m.view.is_contained = true;
                    m.view.risk_tier = RiskTier::Contained;
                    m.view.forensic_point_id = final_case.point_id.clone();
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

    pub fn mark_machine_contained(&self, machine_id: &str, forensic_point: Option<String>) {
        let mut map = self.machines.lock().expect("machines lock");
        if let Some(m) = map.get_mut(machine_id) {
            m.view.is_contained = true;
            m.view.risk_tier = RiskTier::Contained;
            if forensic_point.is_some() {
                m.view.forensic_point_id = forensic_point;
            }
            let _ = self
                .stream_tx
                .send(StreamEvent::MachineUpdated(Box::new(m.view.clone())));
        }
    }

    pub fn mark_machine_restored(&self, machine_id: &str) {
        let mut map = self.machines.lock().expect("machines lock");
        if let Some(m) = map.get_mut(machine_id) {
            m.view.is_contained = false;
            m.view.risk_tier = RiskTier::Green;
            let _ = self
                .stream_tx
                .send(StreamEvent::MachineUpdated(Box::new(m.view.clone())));
        }
    }
}

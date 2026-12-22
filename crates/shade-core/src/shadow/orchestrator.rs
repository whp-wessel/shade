use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use parking_lot::Mutex;
use shade_common::{
    AuditEntry, FeatureAttribution, FeatureVector, ShadowCase, ShadowPhase, ShadowVerdict,
    SinkholeEvent, ThreatClass,
};
use tracing::Instrument;
use uuid::Uuid;

use super::guardrails::ShadowGuardrails;
use crate::classifier::TwoHeadClassifier;
use crate::traits::{
    CaseStore, QUARANTINE_NETWORK_CIDR, QUARANTINE_NETWORK_NAME, ShadowBootRequest,
    VirtaxControlPlane, build_quarantine_egress, verify_quarantine_egress_policy,
};
use crate::verdict::{ShadowTelemetrySample, evaluate_early_exit, evaluate_shadow_verdict};

/// Cap raw persisted `sinkhole_events` rows per shadow clone so a 6,691-handshake `nmap` burst
/// never floods SQLite, while keeping 100% exact totals in memory and on `ShadowCase`.
const MAX_PERSISTED_EVENTS_PER_SHADOW: usize = 100;

/// Callback invoked when a case transitions state or reaches a confirmed verdict.
pub type CaseEventHook = Arc<dyn Fn(ShadowCase) + Send + Sync>;

/// Embeddable Shadow-Fork Verification Orchestrator.
///
/// Parameterized strictly over `Arc<dyn VirtaxControlPlane>` and `Arc<dyn CaseStore>`,
/// with zero HTTP or SQLite dependencies so `virtax-ctl` can embed it directly.
/// Runs the 5-stage lifecycle with ML-backed host verification & early-exit short-circuiting:
///   CAPTURE_POINT -> BOOT_SHADOW -> OBSERVE (early-exit 4–15s) -> VERDICT -> ALWAYS-DESTROY CLEANUP.
#[derive(Clone)]
pub struct ShadowOrchestrator {
    virtax: Arc<dyn VirtaxControlPlane>,
    store: Arc<dyn CaseStore>,
    guardrails: ShadowGuardrails,
    classifier: Arc<Mutex<TwoHeadClassifier>>,
    sinkhole_cidr: Option<String>,
    quarantine_net_id: Arc<tokio::sync::Mutex<Option<String>>>,
    active_obs: Arc<Mutex<HashMap<String, ShadowTelemetrySample>>>,
    ip_to_shadow_id: Arc<Mutex<HashMap<String, String>>>,
    on_case_update: CaseEventHook,
}

impl ShadowOrchestrator {
    pub fn new(
        virtax: Arc<dyn VirtaxControlPlane>,
        store: Arc<dyn CaseStore>,
        guardrails: ShadowGuardrails,
        classifier: Arc<Mutex<TwoHeadClassifier>>,
        sinkhole_cidr: Option<String>,
        on_case_update: CaseEventHook,
    ) -> Self {
        Self {
            virtax,
            store,
            guardrails,
            classifier,
            sinkhole_cidr,
            quarantine_net_id: Arc::new(tokio::sync::Mutex::new(None)),
            active_obs: Arc::new(Mutex::new(HashMap::new())),
            ip_to_shadow_id: Arc::new(Mutex::new(HashMap::new())),
            on_case_update,
        }
    }

    pub fn guardrails(&self) -> &ShadowGuardrails {
        &self.guardrails
    }

    pub fn sinkhole_cidr(&self) -> Option<&str> {
        self.sinkhole_cidr.as_deref()
    }

    pub async fn ensure_quarantine_network(&self) -> shade_common::Result<String> {
        let mut lock = self.quarantine_net_id.lock().await;
        if let Some(ref id) = *lock {
            return Ok(id.clone());
        }
        let id = self
            .virtax
            .ensure_quarantine_network(QUARANTINE_NETWORK_NAME, QUARANTINE_NETWORK_CIDR)
            .await?;
        *lock = Some(id.clone());
        tracing::info!(network_id = %id, cidr = QUARANTINE_NETWORK_CIDR, "verified shade-quarantine Virtax network");
        Ok(id)
    }

    /// Feed a feature window coming from a shadow clone (`shade.role=shadow`).
    /// Runs the trained `model_host_{pmu,nopmu}` Binary Specialist so high-CPU benign workloads
    /// (`llama.cpp`, `cargo`, `zstd`) are never falsely convicted.
    pub fn record_shadow_features(
        &self,
        shadow_machine_id: &str,
        pmu_available: bool,
        fv: &FeatureVector,
    ) {
        let pred = {
            let clf = self.classifier.lock();
            clf.predict_stateless(pmu_available, fv)
        };

        let mut obs = self.active_obs.lock();
        let Some(entry) = obs.get_mut(shadow_machine_id) else {
            return;
        };
        entry.cpu_samples.push(fv.cpu_util_mean_10s);
        entry.hlt_samples.push(fv.kvm_hlt_ratio);
        entry.disk_write_samples.push(fv.disk_write_bps);
        entry.disk_read_samples.push(fv.disk_read_bps);
        entry.host_miner_probs.push(pred.p_host[1]);
        entry.pmu_used = pred.pmu_used;
        if fv.pmu_llc_miss_ratio > 0.0 {
            entry.llc_miss_samples.push(fv.pmu_llc_miss_ratio);
        }
        let win_ports = fv.net_unique_dst_ports_10s.max(0.0) as u64;
        if win_ports > entry.max_window_unique_ports {
            entry.max_window_unique_ports = win_ports;
        }
        if fv.net_syn_ack_ratio > entry.max_window_syn_ack_ratio {
            entry.max_window_syn_ack_ratio = fv.net_syn_ack_ratio;
        }
        if fv.net_egress_bps > entry.max_window_egress_bps {
            entry.max_window_egress_bps = fv.net_egress_bps;
        }
    }

    /// Record a batch of `SinkholeEvent`s in memory (exact counters, zero double-counting,
    /// zero blocking DB locks on the HTTP worker thread) and asynchronously persist up to
    /// `MAX_PERSISTED_EVENTS_PER_SHADOW` sample rows per shadow clone via a single transaction.
    pub fn record_sinkhole_events_batch(&self, events: &[SinkholeEvent]) {
        if events.is_empty() {
            return;
        }

        let mut to_persist = Vec::new();
        {
            let ip_map = self.ip_to_shadow_id.lock();
            let mut obs = self.active_obs.lock();

            for ev in events {
                let shadow_id = ev
                    .shadow_machine_id
                    .as_deref()
                    .or_else(|| ip_map.get(&ev.shadow_ip).map(String::as_str));
                let Some(sid) = shadow_id else {
                    continue;
                };
                let Some(entry) = obs.get_mut(sid) else {
                    continue;
                };

                entry.record_event(ev);

                if entry.persisted_event_rows < MAX_PERSISTED_EVENTS_PER_SHADOW {
                    entry.persisted_event_rows += 1;
                    let mut cloned = ev.clone();
                    if cloned.shadow_machine_id.is_none() {
                        cloned.shadow_machine_id = Some(sid.to_string());
                    }
                    to_persist.push(cloned);
                }
            }
        }

        if !to_persist.is_empty() {
            let store = self.store.clone();
            tokio::spawn(async move {
                if let Err(err) = store.insert_sinkhole_events_batch(to_persist).await {
                    tracing::debug!(error = %err, "failed to persist sinkhole event batch");
                }
            });
        }
    }

    /// Convenience single-event recorder (used by tests and single-event callers).
    pub fn record_sinkhole_event(&self, ev: &SinkholeEvent) {
        self.record_sinkhole_events_batch(std::slice::from_ref(ev));
    }

    /// Trigger and execute a full Shadow-Fork verification case asynchronously.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_verification<F, Fut>(
        &self,
        machine_id: String,
        machine_name: String,
        worker: String,
        suspected_class: ThreatClass,
        trigger_confidence: f64,
        trigger_reason: String,
        trigger_attributions: Vec<FeatureAttribution>,
        manual_override: bool,
        on_finished: F,
    ) -> shade_common::Result<String>
    where
        F: FnOnce(ShadowCase) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let case_id = format!("case_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let permit =
            self.guardrails
                .try_acquire(&worker, &machine_id, &case_id, manual_override)?;

        let observe_sec = self.guardrails.config().observe_duration_sec;
        let initial_case = ShadowCase {
            case_id: case_id.clone(),
            machine_id: machine_id.clone(),
            machine_name,
            worker,
            triggered_at: Utc::now(),
            completed_at: None,
            trigger_reason,
            suspected_class,
            trigger_confidence,
            phase: ShadowPhase::Triggered,
            verdict: ShadowVerdict::Pending,
            point_id: None,
            forensic_point_retained: false,
            shadow_machine_id: None,
            capture_latency_ms: None,
            boot_latency_ms: None,
            observe_duration_sec: observe_sec,
            sinkhole_dns_queries: 0,
            sinkhole_tcp_syns: 0,
            sinkhole_tcp_handshakes: 0,
            sinkhole_unique_ports: 0,
            sinkhole_bytes_attempted: 0,
            shadow_cpu_mean: None,
            shadow_hlt_ratio: None,
            shadow_host_miner_prob: None,
            early_exit_sec: None,
            containment_applied: false,
            verdict_details: None,
            trigger_attributions,
        };
        (self.on_case_update)(initial_case.clone());

        let orch = self.clone();
        let span = tracing::info_span!(
            "shadow_fork",
            case_id = %initial_case.case_id,
            machine_id = %initial_case.machine_id
        );
        tokio::spawn(
            async move {
                let _permit = permit; // Held until cleanup completes
                let _ = orch.store.upsert_case(initial_case.clone()).await;
                let final_case = orch.run_case_lifecycle(initial_case).await;
                on_finished(final_case).await;
            }
            .instrument(span),
        );

        Ok(case_id)
    }

    async fn run_case_lifecycle(&self, mut case: ShadowCase) -> ShadowCase {
        // Pre-flight safety check BEFORE touching Virtax snapshots
        let quarantine_egress = build_quarantine_egress(self.sinkhole_cidr.as_deref());
        if let Err(err) =
            verify_quarantine_egress_policy(&quarantine_egress, self.sinkhole_cidr.as_deref())
        {
            tracing::error!(error = %err, "pre-flight quarantine safety check FAILED; aborting shadow-fork");
            self.guardrails.clear_cooldown(&case.machine_id);
            case.phase = ShadowPhase::Failed;
            case.verdict = ShadowVerdict::Aborted;
            case.verdict_details = Some(format!("Pre-flight isolation check failed: {err}"));
            case.completed_at = Some(Utc::now());
            self.persist_and_emit(&case).await;
            return case;
        }

        let qnet_id = match self.ensure_quarantine_network().await {
            Ok(id) => id,
            Err(err) => {
                self.guardrails.clear_cooldown(&case.machine_id);
                case.phase = ShadowPhase::Failed;
                case.verdict = ShadowVerdict::Aborted;
                case.verdict_details = Some(format!("Quarantine network unavailable: {err}"));
                case.completed_at = Some(Utc::now());
                self.persist_and_emit(&case).await;
                return case;
            }
        };

        let net_name = self
            .virtax
            .get_machine(&case.machine_id)
            .await
            .ok()
            .and_then(|m| m.primary_net().map(|n| n.name.clone()))
            .unwrap_or_else(|| "eth0".into());

        // STAGE 1: CAPTURE_POINT
        case.phase = ShadowPhase::CapturePoint;
        self.persist_and_emit(&case).await;

        let pt_name = format!("shade-pt-{}", case.case_id);
        let captured = match self.virtax.capture_point(&case.machine_id, &pt_name).await {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(error = %err, "Point capture failed");
                self.guardrails.clear_cooldown(&case.machine_id);
                case.phase = ShadowPhase::Failed;
                case.verdict = ShadowVerdict::Aborted;
                case.verdict_details = Some(format!("Point capture failed: {err}"));
                case.completed_at = Some(Utc::now());
                self.persist_and_emit(&case).await;
                return case;
            }
        };
        case.point_id = Some(captured.point_id.clone());
        case.capture_latency_ms = Some(captured.capture_latency_ms);
        tracing::info!(
            point_id = %captured.point_id,
            capture_ms = captured.capture_latency_ms,
            "captured live Point for shadow-fork"
        );

        // STAGE 2: BOOT_SHADOW
        case.phase = ShadowPhase::BootShadow;
        self.persist_and_emit(&case).await;

        let boot_req = ShadowBootRequest {
            point_id: captured.point_id.clone(),
            boot_disk_id: captured.boot_disk_id.clone(),
            parent_machine_id: case.machine_id.clone(),
            case_id: case.case_id.clone(),
            quarantine_network_id: qnet_id,
            quarantine_egress,
            net_name,
        };
        let booted = match self
            .virtax
            .boot_shadow_clone(boot_req, self.sinkhole_cidr.as_deref())
            .await
        {
            Ok(b) => b,
            Err(err) => {
                tracing::error!(error = %err, "Shadow clone boot failed");
                let _ = self.virtax.delete_point(&captured.point_id).await;
                self.guardrails.clear_cooldown(&case.machine_id);
                case.phase = ShadowPhase::Failed;
                case.verdict = ShadowVerdict::Aborted;
                case.verdict_details = Some(format!("Shadow clone boot failed: {err}"));
                case.completed_at = Some(Utc::now());
                self.persist_and_emit(&case).await;
                return case;
            }
        };

        let shadow_id = booted.shadow_machine_id.clone();
        let shadow_ip = booted.shadow_ip.clone();
        case.shadow_machine_id = Some(shadow_id.clone());
        case.boot_latency_ms = Some(booted.boot_latency_ms);
        tracing::info!(
            shadow_machine_id = %shadow_id,
            shadow_ip = %shadow_ip,
            boot_ms = booted.boot_latency_ms,
            "shadow clone running in shade-quarantine"
        );

        // Register live observation collectors
        {
            self.active_obs
                .lock()
                .insert(shadow_id.clone(), ShadowTelemetrySample::default());
            if !shadow_ip.is_empty() {
                self.ip_to_shadow_id
                    .lock()
                    .insert(shadow_ip.clone(), shadow_id.clone());
            }
        }

        // STAGE 3: OBSERVE (1s cadence with early-exit short-circuiting for unmistakable attacks)
        case.phase = ShadowPhase::Observe;
        self.persist_and_emit(&case).await;

        let total_obs_sec = case.observe_duration_sec.clamp(5, 40);
        let mut elapsed = 0u64;
        let mut early_verdict: Option<(ShadowVerdict, String)> = None;
        while elapsed < total_obs_sec {
            let step = 1u64.min(total_obs_sec - elapsed);
            tokio::time::sleep(Duration::from_secs(step)).await;
            elapsed += step;

            let maybe_early = {
                let obs = self.active_obs.lock();
                if let Some(sample) = obs.get(&shadow_id) {
                    apply_sample_to_case(sample, &mut case);
                    evaluate_early_exit(case.suspected_class, sample, elapsed)
                } else {
                    None
                }
            };

            if elapsed.is_multiple_of(2) || maybe_early.is_some() {
                self.persist_and_emit(&case).await;
            }

            if let Some(ev) = maybe_early {
                case.early_exit_sec = Some(elapsed);
                tracing::info!(
                    elapsed_sec = elapsed,
                    details = %ev.1,
                    "early-exit short-circuiting Shadow-Fork observation"
                );
                early_verdict = Some(ev);
                break;
            }
        }

        // Collect final snapshot and unregister collectors
        let final_sample = {
            if !shadow_ip.is_empty() {
                self.ip_to_shadow_id.lock().remove(&shadow_ip);
            }
            self.active_obs
                .lock()
                .remove(&shadow_id)
                .unwrap_or_default()
        };

        // STAGE 4: VERDICT
        case.phase = ShadowPhase::Verdict;
        let (verdict, details) = early_verdict
            .unwrap_or_else(|| evaluate_shadow_verdict(case.suspected_class, &final_sample));
        case.verdict = verdict;
        case.verdict_details = Some(details);
        apply_sample_to_case(&final_sample, &mut case);
        self.persist_and_emit(&case).await;

        // STAGE 5: ACT & CLEANUP — ALWAYS destroy shadow clone immediately!
        case.phase = ShadowPhase::Cleanup;
        self.persist_and_emit(&case).await;

        if let Err(err) = self.virtax.destroy_machine_and_disks(&shadow_id).await {
            tracing::error!(shadow_machine_id = %shadow_id, error = %err, "failed to destroy shadow clone (TTL watchdog will retry)");
        } else {
            tracing::info!(shadow_machine_id = %shadow_id, "destroyed ephemeral shadow clone");
        }

        match verdict {
            ShadowVerdict::ConfirmedAbuse => {
                case.forensic_point_retained = true;
            }
            ShadowVerdict::FalsePositiveCleared
            | ShadowVerdict::Aborted
            | ShadowVerdict::Pending => {
                if let Err(err) = self.virtax.delete_point(&captured.point_id).await {
                    tracing::warn!(point_id = %captured.point_id, error = %err, "failed to delete temporary point");
                }
                case.forensic_point_retained = false;
                if verdict == ShadowVerdict::FalsePositiveCleared {
                    self.guardrails.suppress_false_positive(&case.machine_id);
                }
            }
        }

        case.phase = ShadowPhase::Completed;
        case.completed_at = Some(Utc::now());
        self.persist_and_emit(&case).await;

        let _ = self
            .store
            .insert_audit(AuditEntry {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                actor: "shade-shadow-orchestrator".into(),
                action: format!("shadow_verdict_{:?}", verdict).to_lowercase(),
                machine_id: Some(case.machine_id.clone()),
                case_id: Some(case.case_id.clone()),
                details: serde_json::json!({
                    "verdict": verdict,
                    "suspected_class": case.suspected_class,
                    "capture_latency_ms": case.capture_latency_ms,
                    "boot_latency_ms": case.boot_latency_ms,
                    "early_exit_sec": case.early_exit_sec,
                    "sinkhole_tcp_syns": case.sinkhole_tcp_syns,
                    "sinkhole_tcp_handshakes": case.sinkhole_tcp_handshakes,
                    "sinkhole_unique_ports": case.sinkhole_unique_ports,
                    "sinkhole_dns_queries": case.sinkhole_dns_queries,
                    "sinkhole_bytes_attempted": case.sinkhole_bytes_attempted,
                    "shadow_host_miner_prob": case.shadow_host_miner_prob,
                    "forensic_point_id": if case.forensic_point_retained { case.point_id.clone() } else { None },
                }),
            })
            .await;

        case
    }

    async fn persist_and_emit(&self, case: &ShadowCase) {
        let _ = self.store.upsert_case(case.clone()).await;
        (self.on_case_update)(case.clone());
    }
}

fn apply_sample_to_case(s: &ShadowTelemetrySample, case: &mut ShadowCase) {
    case.sinkhole_dns_queries = s.dns_queries;
    case.sinkhole_tcp_syns = s.tcp_syns;
    case.sinkhole_tcp_handshakes = s.tcp_handshakes;
    case.sinkhole_unique_ports = (s.unique_ports.len() as u64).max(s.max_window_unique_ports);
    case.sinkhole_bytes_attempted = s.bytes_attempted;
    if !s.cpu_samples.is_empty() {
        case.shadow_cpu_mean = Some(s.cpu_samples.iter().sum::<f64>() / s.cpu_samples.len() as f64);
    }
    if !s.hlt_samples.is_empty() {
        case.shadow_hlt_ratio =
            Some(s.hlt_samples.iter().sum::<f64>() / s.hlt_samples.len() as f64);
    }
    if !s.host_miner_probs.is_empty() {
        case.shadow_host_miner_prob =
            Some(s.host_miner_probs.iter().sum::<f64>() / s.host_miner_probs.len() as f64);
    }
}

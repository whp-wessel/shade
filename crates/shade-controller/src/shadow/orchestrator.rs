use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use shade_common::{
    AuditEntry, FeatureAttribution, FeatureVector, ShadowCase, ShadowPhase, ShadowVerdict,
    SinkholeEvent, SinkholeEventKind, ThreatClass,
};
use uuid::Uuid;

use super::guardrails::ShadowGuardrails;
use crate::db::ShadeDb;
use crate::virtax::{
    QUARANTINE_NETWORK_CIDR, QUARANTINE_NETWORK_NAME, ShadowBootRequest, VirtaxClient,
    build_quarantine_egress, verify_quarantine_egress_policy,
};

/// Live telemetry collected during a shadow clone's observation window.
#[derive(Debug, Clone, Default)]
pub struct ShadowTelemetrySample {
    pub cpu_samples: Vec<f64>,
    pub hlt_samples: Vec<f64>,
    pub disk_write_samples: Vec<f64>,
    pub disk_read_samples: Vec<f64>,
    pub llc_miss_samples: Vec<f64>,
    pub max_window_unique_ports: u64,
    pub max_window_syn_ack_ratio: f64,
    pub max_window_egress_bps: f64,
    pub dns_queries: u64,
    pub tcp_syns: u64,
    pub unique_ports: HashSet<u16>,
    pub unique_dst_hashes: HashSet<u64>,
    pub bytes_attempted: u64,
    pub connection_timestamps_ms: Vec<i64>,
}

/// Callback invoked when a case transitions state or reaches a confirmed verdict.
pub type CaseEventHook = Arc<dyn Fn(ShadowCase) + Send + Sync>;

/// Shadow-Fork Verification Orchestrator (spec.md Section 5.4).
/// Runs the full 5-stage lifecycle:
///   CAPTURE_POINT -> BOOT_SHADOW -> OBSERVE -> VERDICT -> ALWAYS-DESTROY CLEANUP.
#[derive(Clone)]
pub struct ShadowOrchestrator {
    virtax: Arc<dyn VirtaxClient>,
    db: ShadeDb,
    guardrails: ShadowGuardrails,
    sinkhole_cidr: Option<String>,
    quarantine_net_id: Arc<tokio::sync::Mutex<Option<String>>>,
    /// Active shadow telemetry collectors keyed by shadow_machine_id and shadow_ip
    active_obs: Arc<Mutex<HashMap<String, ShadowTelemetrySample>>>,
    ip_to_shadow_id: Arc<Mutex<HashMap<String, String>>>,
    on_case_update: CaseEventHook,
}

impl ShadowOrchestrator {
    pub fn new(
        virtax: Arc<dyn VirtaxClient>,
        db: ShadeDb,
        guardrails: ShadowGuardrails,
        sinkhole_cidr: Option<String>,
        on_case_update: CaseEventHook,
    ) -> Self {
        Self {
            virtax,
            db,
            guardrails,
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
    pub fn record_shadow_features(&self, shadow_machine_id: &str, fv: &FeatureVector) {
        let mut obs = self.active_obs.lock().expect("obs lock");
        let Some(entry) = obs.get_mut(shadow_machine_id) else {
            return;
        };
        entry.cpu_samples.push(fv.cpu_util_mean_10s);
        entry.hlt_samples.push(fv.kvm_hlt_ratio);
        entry.disk_write_samples.push(fv.disk_write_bps);
        entry.disk_read_samples.push(fv.disk_read_bps);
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

    /// Feed a `SinkholeEvent` from either `shade-sinkhole` (matched by `shadow_ip`) or
    /// `shade-agent`'s pre-egress TCX `SHADOW_EVENTS` ringbuf (matched by `shadow_machine_id`).
    pub fn record_sinkhole_event(&self, ev: &SinkholeEvent) {
        let _ = self.db.insert_sinkhole_event(ev);

        let shadow_id = ev.shadow_machine_id.clone().or_else(|| {
            self.ip_to_shadow_id
                .lock()
                .expect("ip map lock")
                .get(&ev.shadow_ip)
                .cloned()
        });
        let Some(sid) = shadow_id else {
            return;
        };

        let mut obs = self.active_obs.lock().expect("obs lock");
        let Some(entry) = obs.get_mut(&sid) else {
            return;
        };

        match ev.kind {
            SinkholeEventKind::DnsQuery => {
                entry.dns_queries += 1;
            }
            SinkholeEventKind::TcpSyn | SinkholeEventKind::TcpHandshake => {
                entry.tcp_syns += 1;
                entry.unique_ports.insert(ev.dst_port);
                if ev.dst_ip_hash != 0 {
                    entry.unique_dst_hashes.insert(ev.dst_ip_hash);
                }
                entry
                    .connection_timestamps_ms
                    .push(ev.timestamp.timestamp_millis());
            }
            SinkholeEventKind::TcpDataAttempt | SinkholeEventKind::UdpAttempt => {
                entry.bytes_attempted = entry.bytes_attempted.saturating_add(ev.bytes_count);
                entry.unique_ports.insert(ev.dst_port);
            }
        }
    }

    /// Trigger and execute a full Shadow-Fork verification case asynchronously.
    /// Returns the created `case_id` immediately if guardrail permit succeeds;
    /// calls `on_confirmed` closure if the verdict is `ConfirmedAbuse`.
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
        let permit = self
            .guardrails
            .try_acquire(&machine_id, &case_id, manual_override)?;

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
            sinkhole_unique_ports: 0,
            sinkhole_bytes_attempted: 0,
            shadow_cpu_mean: None,
            shadow_hlt_ratio: None,
            containment_applied: false,
            verdict_details: None,
            trigger_attributions,
        };
        let _ = self.db.upsert_case(&initial_case);
        (self.on_case_update)(initial_case.clone());

        let orch = self.clone();
        tokio::spawn(async move {
            let _permit = permit; // Held until cleanup completes
            let final_case = orch.run_case_lifecycle(initial_case).await;
            on_finished(final_case).await;
        });

        Ok(case_id)
    }

    async fn run_case_lifecycle(&self, mut case: ShadowCase) -> ShadowCase {
        let span = tracing::info_span!(
            "shadow_fork",
            case_id = %case.case_id,
            machine_id = %case.machine_id
        );
        let _enter = span.enter();

        // Pre-flight safety check BEFORE touching Virtax snapshots
        let quarantine_egress = build_quarantine_egress(self.sinkhole_cidr.as_deref());
        if let Err(err) =
            verify_quarantine_egress_policy(&quarantine_egress, self.sinkhole_cidr.as_deref())
        {
            tracing::error!(error = %err, "pre-flight quarantine safety check FAILED; aborting shadow-fork");
            case.phase = ShadowPhase::Failed;
            case.verdict = ShadowVerdict::Aborted;
            case.verdict_details = Some(format!("Pre-flight isolation check failed: {err}"));
            case.completed_at = Some(Utc::now());
            self.persist_and_emit(&case);
            return case;
        }

        let qnet_id = match self.ensure_quarantine_network().await {
            Ok(id) => id,
            Err(err) => {
                case.phase = ShadowPhase::Failed;
                case.verdict = ShadowVerdict::Aborted;
                case.verdict_details = Some(format!("Quarantine network unavailable: {err}"));
                case.completed_at = Some(Utc::now());
                self.persist_and_emit(&case);
                return case;
            }
        };

        // Determine primary net device name on original machine
        let net_name = self
            .virtax
            .get_machine(&case.machine_id)
            .await
            .ok()
            .and_then(|m| m.primary_net().map(|n| n.name.clone()))
            .unwrap_or_else(|| "eth0".into());

        // STAGE 1: CAPTURE_POINT
        case.phase = ShadowPhase::CapturePoint;
        self.persist_and_emit(&case);

        let pt_name = format!("shade-pt-{}", case.case_id);
        let captured = match self.virtax.capture_point(&case.machine_id, &pt_name).await {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(error = %err, "Point capture failed");
                case.phase = ShadowPhase::Failed;
                case.verdict = ShadowVerdict::Aborted;
                case.verdict_details = Some(format!("Point capture failed: {err}"));
                case.completed_at = Some(Utc::now());
                self.persist_and_emit(&case);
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
        self.persist_and_emit(&case);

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
                case.phase = ShadowPhase::Failed;
                case.verdict = ShadowVerdict::Aborted;
                case.verdict_details = Some(format!("Shadow clone boot failed: {err}"));
                case.completed_at = Some(Utc::now());
                self.persist_and_emit(&case);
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
                .expect("obs lock")
                .insert(shadow_id.clone(), ShadowTelemetrySample::default());
            if !shadow_ip.is_empty() {
                self.ip_to_shadow_id
                    .lock()
                    .expect("ip map lock")
                    .insert(shadow_ip.clone(), shadow_id.clone());
            }
        }

        // STAGE 3: OBSERVE (stream live sinkhole counters to UI every 2 seconds)
        case.phase = ShadowPhase::Observe;
        self.persist_and_emit(&case);

        let total_obs_sec = case.observe_duration_sec.clamp(5, 40);
        let mut elapsed = 0u64;
        while elapsed < total_obs_sec {
            let step = 2u64.min(total_obs_sec - elapsed);
            tokio::time::sleep(Duration::from_secs(step)).await;
            elapsed += step;
            self.sync_live_counters(&shadow_id, &mut case);
            self.persist_and_emit(&case);
        }

        // Collect final snapshot and unregister collectors
        let final_sample = {
            if !shadow_ip.is_empty() {
                self.ip_to_shadow_id
                    .lock()
                    .expect("ip map lock")
                    .remove(&shadow_ip);
            }
            self.active_obs
                .lock()
                .expect("obs lock")
                .remove(&shadow_id)
                .unwrap_or_default()
        };

        // STAGE 4: VERDICT
        case.phase = ShadowPhase::Verdict;
        let (verdict, details) = evaluate_shadow_verdict(case.suspected_class, &final_sample);
        case.verdict = verdict;
        case.verdict_details = Some(details);
        apply_sample_to_case(&final_sample, &mut case);
        self.persist_and_emit(&case);

        // STAGE 5: ACT & CLEANUP — ALWAYS destroy shadow clone immediately!
        case.phase = ShadowPhase::Cleanup;
        self.persist_and_emit(&case);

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
                // Delete temporary Point on false positive so zero storage leaks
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
        self.persist_and_emit(&case);

        let _ = self.db.insert_audit(&AuditEntry {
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
                "sinkhole_tcp_syns": case.sinkhole_tcp_syns,
                "sinkhole_unique_ports": case.sinkhole_unique_ports,
                "sinkhole_dns_queries": case.sinkhole_dns_queries,
                "forensic_point_id": if case.forensic_point_retained { case.point_id.clone() } else { None },
            }),
        });

        case
    }

    fn sync_live_counters(&self, shadow_id: &str, case: &mut ShadowCase) {
        if let Some(sample) = self.active_obs.lock().expect("obs lock").get(shadow_id) {
            apply_sample_to_case(sample, case);
        }
    }

    fn persist_and_emit(&self, case: &ShadowCase) {
        let _ = self.db.upsert_case(case);
        (self.on_case_update)(case.clone());
    }
}

fn apply_sample_to_case(s: &ShadowTelemetrySample, case: &mut ShadowCase) {
    case.sinkhole_dns_queries = s.dns_queries;
    case.sinkhole_tcp_syns = s.tcp_syns;
    case.sinkhole_unique_ports = (s.unique_ports.len() as u64).max(s.max_window_unique_ports);
    case.sinkhole_bytes_attempted = s.bytes_attempted;
    if !s.cpu_samples.is_empty() {
        case.shadow_cpu_mean = Some(s.cpu_samples.iter().sum::<f64>() / s.cpu_samples.len() as f64);
    }
    if !s.hlt_samples.is_empty() {
        case.shadow_hlt_ratio =
            Some(s.hlt_samples.iter().sum::<f64>() / s.hlt_samples.len() as f64);
    }
}

/// Combine shadow clone host physics + sinkhole/pre-egress attempts into a deterministic verdict.
pub fn evaluate_shadow_verdict(
    suspected: ThreatClass,
    s: &ShadowTelemetrySample,
) -> (ShadowVerdict, String) {
    let cpu_mean = if s.cpu_samples.is_empty() {
        0.0
    } else {
        s.cpu_samples.iter().sum::<f64>() / s.cpu_samples.len() as f64
    };
    let hlt_mean = if s.hlt_samples.is_empty() {
        1.0
    } else {
        s.hlt_samples.iter().sum::<f64>() / s.hlt_samples.len() as f64
    };
    let disk_w_mean = if s.disk_write_samples.is_empty() {
        0.0
    } else {
        s.disk_write_samples.iter().sum::<f64>() / s.disk_write_samples.len() as f64
    };
    let llc_mean = if s.llc_miss_samples.is_empty() {
        0.0
    } else {
        s.llc_miss_samples.iter().sum::<f64>() / s.llc_miss_samples.len() as f64
    };

    // High-signal cross-class confirmations first (e.g., if alerted as anomaly/disagreement)
    let eff_ports = (s.unique_ports.len() as u64).max(s.max_window_unique_ports);
    if eff_ports >= 15 || s.tcp_syns >= 25 || s.max_window_syn_ack_ratio >= 10.0 {
        return (
            ShadowVerdict::ConfirmedAbuse,
            format!(
                "Confirmed port scan in quarantine: {} SYN attempts across {} unique ports (syn/ack={:.1})",
                s.tcp_syns, eff_ports, s.max_window_syn_ack_ratio
            ),
        );
    }

    match suspected {
        ThreatClass::Cryptominer => {
            let sustained_compute = cpu_mean >= 0.45 && hlt_mean < 0.20 && disk_w_mean < 300_000.0;
            let network_or_cache =
                s.tcp_syns >= 1 || s.dns_queries >= 1 || llc_mean >= 0.10 || cpu_mean >= 0.78;
            if sustained_compute && network_or_cache {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed cryptominer in quarantine: sustained {:.0}% CPU, {:.2}% HLT exits, {:.1}% cache-miss, {} pool reconnect attempts",
                        cpu_mean * 100.0,
                        hlt_mean * 100.0,
                        llc_mean * 100.0,
                        s.tcp_syns
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    format!(
                        "Cleared in quarantine: CPU {:.0}%, HLT {:.2}%, disk_w {:.0} B/s — consistent with benign compute burst",
                        cpu_mean * 100.0,
                        hlt_mean * 100.0,
                        disk_w_mean
                    ),
                )
            }
        }
        ThreatClass::NetScanner => {
            if eff_ports >= 10 || s.tcp_syns >= 15 || s.max_window_syn_ack_ratio >= 8.0 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed net_scanner in quarantine: {} SYNs targeting {} unique ports (syn/ack={:.1})",
                        s.tcp_syns, eff_ports, s.max_window_syn_ack_ratio
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    format!(
                        "Cleared in quarantine: only {} SYNs / {} ports observed",
                        s.tcp_syns, eff_ports
                    ),
                )
            }
        }
        ThreatClass::C2Beacon => {
            if s.tcp_syns >= 2 || (s.tcp_syns >= 1 && s.dns_queries >= 1) || s.dns_queries >= 3 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed c2_beacon in quarantine: {} periodic callback attempts and {} DNS probes into sinkhole",
                        s.tcp_syns, s.dns_queries
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    format!(
                        "Cleared in quarantine: no repeated beacon cadence ({} SYNs, {} DNS)",
                        s.tcp_syns, s.dns_queries
                    ),
                )
            }
        }
        ThreatClass::DataExfil => {
            if s.bytes_attempted >= 32_768 || s.tcp_syns >= 3 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed data_exfil in quarantine: {} B outbound transfer / {} reconnect attempts into sinkhole",
                        s.bytes_attempted, s.tcp_syns
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    "Cleared in quarantine: no sustained bulk outbound exfiltration attempts"
                        .into(),
                )
            }
        }
        ThreatClass::Benign => {
            if cpu_mean >= 0.80 && hlt_mean < 0.08 && disk_w_mean < 100_000.0 && s.tcp_syns >= 1 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed stealth abuse via drift escalation: {:.0}% flat CPU + {} outbound attempts",
                        cpu_mean * 100.0,
                        s.tcp_syns
                    ),
                )
            } else if s.tcp_syns >= 3 || s.dns_queries >= 4 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed suspicious egress in quarantine: {} SYNs, {} DNS queries",
                        s.tcp_syns, s.dns_queries
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    "Cleared in quarantine: workload behaved benignly in isolation".into(),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadow::guardrails::GuardrailConfig;
    use crate::virtax::MockVirtaxClient;

    #[tokio::test]
    async fn full_shadow_fork_lifecycle_confirms_scanner_and_destroys_clone() {
        let mock = Arc::new(MockVirtaxClient::new());
        mock.seed_production_vm("mch_prod_1", "sim-scanner", "10.64.0.10", Some("pnt_base"));
        let db = ShadeDb::open_in_memory().unwrap();
        let guard = ShadowGuardrails::new(GuardrailConfig {
            observe_duration_sec: 5,
            ..Default::default()
        });
        let orch = ShadowOrchestrator::new(mock.clone(), db.clone(), guard, None, Arc::new(|_| {}));

        let done_tx = Arc::new(tokio::sync::Notify::new());
        let done_rx = done_tx.clone();
        let orch_feed = orch.clone();
        let mock_feed = mock.clone();

        let case_id = orch
            .spawn_verification(
                "mch_prod_1".into(),
                "sim-scanner".into(),
                "worker-0".into(),
                ThreatClass::NetScanner,
                0.94,
                "scanner test".into(),
                vec![],
                false,
                move |_final_case| async move {
                    done_tx.notify_one();
                },
            )
            .unwrap();

        // Wait briefly for shadow clone boot, then inject 20 SYN sinkhole events
        tokio::time::sleep(Duration::from_millis(300)).await;
        let shadows: Vec<String> = mock_feed
            .list_machines()
            .await
            .unwrap()
            .into_iter()
            .filter(|m| m.is_shadow_clone())
            .map(|m| m.id)
            .collect();
        assert_eq!(shadows.len(), 1);
        for port in 1000..1025u16 {
            orch_feed.record_sinkhole_event(&SinkholeEvent {
                timestamp: Utc::now(),
                shadow_machine_id: Some(shadows[0].clone()),
                shadow_ip: "10.70.254.10".into(),
                kind: SinkholeEventKind::TcpSyn,
                dst_port: port,
                dst_ip_hash: port as u64,
                handshake_completed: false,
                bytes_count: 60,
                rcode: None,
            });
        }

        done_rx.notified().await;
        let saved = db.get_case(&case_id).unwrap().unwrap();
        assert_eq!(saved.phase, ShadowPhase::Completed);
        assert_eq!(saved.verdict, ShadowVerdict::ConfirmedAbuse);
        assert!(saved.forensic_point_retained);
        assert_eq!(
            mock.active_shadow_count(),
            0,
            "shadow clone must be destroyed"
        );
    }
}

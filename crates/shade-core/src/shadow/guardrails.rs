use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use parking_lot::Mutex;
use shade_common::{AuditEntry, Result, ShadeError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::traits::{CaseStore, VirtaxControlPlane};

#[derive(Debug, Clone)]
pub struct GuardrailConfig {
    pub max_concurrent_shadows_per_worker: usize,
    pub min_host_free_ram_ratio: f64,
    pub shadow_hard_ttl_sec: u64,
    pub per_vm_fork_cooldown_sec: u64,
    pub false_positive_suppress_sec: u64,
    pub observe_duration_sec: u64,
}

impl Default for GuardrailConfig {
    fn default() -> Self {
        Self {
            max_concurrent_shadows_per_worker: 2,
            min_host_free_ram_ratio: 0.15,
            shadow_hard_ttl_sec: 45,
            per_vm_fork_cooldown_sec: 300,
            false_positive_suppress_sec: 1800,
            observe_duration_sec: 25,
        }
    }
}

struct WorkerGuardState {
    sem: Arc<Semaphore>,
    active_shadow_count: usize,
    last_host_free_ram_ratio: f64,
}

impl WorkerGuardState {
    fn new(max_per_worker: usize) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(max_per_worker.max(1))),
            active_shadow_count: 0,
            last_host_free_ram_ratio: 1.0,
        }
    }
}

/// Anti-DoS & Resource Guardrails for Shadow-Forking,
/// strictly scoped **per worker** so multi-worker clusters scale horizontally:
///   - Per-worker concurrency semaphore (`max_concurrent_shadows_per_worker = 2`)
///   - Per-worker host free RAM ratio guard (`>= 15%`)
///   - Per-VM fork cooldown (`300s`) and cleared-FP suppression (`30m`)
///   - Independent 45s hard TTL watchdog sweeping any aged `shade.role=shadow` VM
///   - Startup orphan sweeper destroying any leftover shadow clones after crash/SIGKILL
#[derive(Clone)]
pub struct ShadowGuardrails {
    cfg: GuardrailConfig,
    inner: Arc<Mutex<GuardrailState>>,
}

#[derive(Default)]
struct GuardrailState {
    workers: HashMap<String, WorkerGuardState>,
    last_fork_at: HashMap<String, Instant>,
    fp_suppressed_until: HashMap<String, Instant>,
    active_parent_vms: HashMap<String, String>, // parent_machine_id -> case_id
}

impl ShadowGuardrails {
    pub fn new(cfg: GuardrailConfig) -> Self {
        Self {
            cfg,
            inner: Arc::new(Mutex::new(GuardrailState::default())),
        }
    }

    pub fn config(&self) -> &GuardrailConfig {
        &self.cfg
    }

    pub fn update_host_free_ram_ratio(&self, worker_id: &str, ratio: f64) {
        let mut s = self.inner.lock();
        let entry = s
            .workers
            .entry(worker_id.to_string())
            .or_insert_with(|| WorkerGuardState::new(self.cfg.max_concurrent_shadows_per_worker));
        entry.last_host_free_ram_ratio = ratio.clamp(0.0, 1.0);
    }

    pub fn active_shadow_count(&self) -> usize {
        self.inner
            .lock()
            .workers
            .values()
            .map(|w| w.active_shadow_count)
            .sum()
    }

    pub fn active_shadow_count_for_worker(&self, worker_id: &str) -> usize {
        self.inner
            .lock()
            .workers
            .get(worker_id)
            .map(|w| w.active_shadow_count)
            .unwrap_or(0)
    }

    /// Attempt to acquire a per-worker Shadow-Fork slot. `manual_override` bypasses cooldown/suppression
    /// (for explicit `shade-ctl fork`), while STILL enforcing per-worker concurrency & memory caps!
    pub fn try_acquire(
        &self,
        worker_id: &str,
        parent_machine_id: &str,
        case_id: &str,
        manual_override: bool,
    ) -> Result<ShadowPermit> {
        let mut s = self.inner.lock();
        let now = Instant::now();
        if s.last_fork_at.len() > 64 || s.fp_suppressed_until.len() > 64 {
            let cooldown = Duration::from_secs(self.cfg.per_vm_fork_cooldown_sec);
            s.last_fork_at
                .retain(|_, last| now.duration_since(*last) < cooldown);
            s.fp_suppressed_until.retain(|_, until| now < *until);
        }

        if s.active_parent_vms.contains_key(parent_machine_id) {
            return Err(ShadeError::Guardrail(format!(
                "shadow verification already in progress for {parent_machine_id}"
            )));
        }

        if !manual_override {
            if let Some(&until) = s.fp_suppressed_until.get(parent_machine_id)
                && now < until
            {
                return Err(ShadeError::Guardrail(format!(
                    "{parent_machine_id} is in false-positive suppression window"
                )));
            }
            if let Some(&last) = s.last_fork_at.get(parent_machine_id)
                && now.duration_since(last) < Duration::from_secs(self.cfg.per_vm_fork_cooldown_sec)
            {
                return Err(ShadeError::Guardrail(format!(
                    "{parent_machine_id} is in per-VM fork cooldown ({}s)",
                    self.cfg.per_vm_fork_cooldown_sec
                )));
            }
        }

        let max_per_worker = self.cfg.max_concurrent_shadows_per_worker;
        let min_ram = self.cfg.min_host_free_ram_ratio;
        let worker_state = s
            .workers
            .entry(worker_id.to_string())
            .or_insert_with(|| WorkerGuardState::new(max_per_worker));

        if worker_state.last_host_free_ram_ratio < min_ram {
            return Err(ShadeError::Guardrail(format!(
                "worker '{worker_id}' free RAM {:.1}% below minimum {:.1}%",
                worker_state.last_host_free_ram_ratio * 100.0,
                min_ram * 100.0
            )));
        }

        let permit = worker_state.sem.clone().try_acquire_owned().map_err(|_| {
            ShadeError::Guardrail(format!(
                "worker '{worker_id}' reached max_concurrent_shadows_per_worker ({max_per_worker})"
            ))
        })?;

        worker_state.active_shadow_count += 1;
        s.active_parent_vms
            .insert(parent_machine_id.to_string(), case_id.to_string());
        s.last_fork_at
            .insert(parent_machine_id.to_string(), Instant::now());

        Ok(ShadowPermit {
            _permit: permit,
            worker_id: worker_id.to_string(),
            parent_machine_id: parent_machine_id.to_string(),
            inner: self.inner.clone(),
        })
    }

    pub fn suppress_false_positive(&self, parent_machine_id: &str) {
        let mut s = self.inner.lock();
        s.fp_suppressed_until.insert(
            parent_machine_id.to_string(),
            Instant::now() + Duration::from_secs(self.cfg.false_positive_suppress_sec),
        );
    }

    /// Clear per-VM cooldown after a pre-observation failure (e.g., transient Virtax API error)
    /// so the VM is not locked out of verification for 5 minutes when no observation ever ran.
    pub fn clear_cooldown(&self, parent_machine_id: &str) {
        self.inner.lock().last_fork_at.remove(parent_machine_id);
    }

    /// Prune expired cooldown & false-positive suppression entries to bound memory O(active VMs).
    pub fn prune_expired(&self) {
        let mut s = self.inner.lock();
        let now = Instant::now();
        let cooldown = Duration::from_secs(self.cfg.per_vm_fork_cooldown_sec);
        s.last_fork_at
            .retain(|_, last| now.duration_since(*last) < cooldown);
        s.fp_suppressed_until.retain(|_, until| now < *until);
    }

    /// Startup Orphan Sweeper: unconditionally destroys any leftover `shade.role=shadow` machines.
    pub async fn sweep_orphans(virtax: &dyn VirtaxControlPlane, store: &dyn CaseStore) -> usize {
        let Ok(machines) = virtax.list_machines().await else {
            tracing::warn!("orphan sweeper failed to list Virtax machines");
            return 0;
        };
        let mut swept = 0usize;
        for m in machines {
            if !m.is_shadow_clone() {
                continue;
            }
            tracing::warn!(
                shadow_machine_id = %m.id,
                parent = ?m.shadow_parent_id(),
                "startup orphan sweeper destroying leftover shadow clone"
            );
            if let Err(err) = virtax.destroy_machine_and_disks(&m.id).await {
                tracing::error!(shadow_machine_id = %m.id, error = %err, "failed to destroy orphan shadow clone");
            } else {
                swept += 1;
                let _ = store
                    .insert_audit(AuditEntry {
                        id: Uuid::new_v4().to_string(),
                        timestamp: Utc::now(),
                        actor: "shade-orphan-sweeper".into(),
                        action: "destroy_orphan_shadow".into(),
                        machine_id: m.shadow_parent_id(),
                        case_id: m.shadow_case_id(),
                        details: serde_json::json!({ "shadow_machine_id": m.id }),
                    })
                    .await;
            }
        }
        if swept > 0 {
            tracing::info!(swept, "startup orphan sweeper cleaned up shadow clones");
        }
        swept
    }

    /// Independent 45s Hard TTL Watchdog: destroys any `shade.role=shadow` VM older than `hard_ttl_sec`.
    /// Falls back to a local `first_seen` monotonic clock if Virtax omits `made_at`.
    pub fn spawn_ttl_watchdog(
        virtax: Arc<dyn VirtaxControlPlane>,
        store: Arc<dyn CaseStore>,
        hard_ttl_sec: u64,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            let mut first_seen: HashMap<String, Instant> = HashMap::new();
            loop {
                ticker.tick().await;
                let Ok(machines) = virtax.list_machines().await else {
                    continue;
                };
                let now = Utc::now();
                let mut active_shadow_ids = HashSet::new();
                for m in machines {
                    if !m.is_shadow_clone() {
                        continue;
                    }
                    active_shadow_ids.insert(m.id.clone());
                    let age_sec = match m.made_at {
                        Some(t) => (now - t).num_seconds().max(0) as u64,
                        None => first_seen
                            .entry(m.id.clone())
                            .or_insert_with(Instant::now)
                            .elapsed()
                            .as_secs(),
                    };
                    if age_sec > hard_ttl_sec {
                        tracing::error!(
                            shadow_machine_id = %m.id,
                            age_sec,
                            hard_ttl_sec,
                            "hard TTL watchdog destroying overdue shadow clone!"
                        );
                        if virtax.destroy_machine_and_disks(&m.id).await.is_ok() {
                            first_seen.remove(&m.id);
                            let _ = store
                                .insert_audit(AuditEntry {
                                    id: Uuid::new_v4().to_string(),
                                    timestamp: Utc::now(),
                                    actor: "shade-ttl-watchdog".into(),
                                    action: "watchdog_kill_shadow".into(),
                                    machine_id: m.shadow_parent_id(),
                                    case_id: m.shadow_case_id(),
                                    details: serde_json::json!({
                                        "shadow_machine_id": m.id,
                                        "age_sec": age_sec,
                                        "hard_ttl_sec": hard_ttl_sec,
                                    }),
                                })
                                .await;
                        }
                    }
                }
                first_seen.retain(|id, _| active_shadow_ids.contains(id));
            }
        })
    }
}

pub struct ShadowPermit {
    _permit: OwnedSemaphorePermit,
    worker_id: String,
    parent_machine_id: String,
    inner: Arc<Mutex<GuardrailState>>,
}

impl Drop for ShadowPermit {
    fn drop(&mut self) {
        let mut s = self.inner.lock();
        s.active_parent_vms.remove(&self.parent_machine_id);
        if let Some(w) = s.workers.get_mut(&self.worker_id) {
            w.active_shadow_count = w.active_shadow_count.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_worker_concurrency_ram_and_cooldown() {
        let g = ShadowGuardrails::new(GuardrailConfig {
            max_concurrent_shadows_per_worker: 2,
            ..Default::default()
        });
        let p1 = g
            .try_acquire("worker-0", "mch_1", "c1", false)
            .expect("w0 slot 1");
        let p2 = g
            .try_acquire("worker-0", "mch_2", "c2", false)
            .expect("w0 slot 2");
        assert!(
            g.try_acquire("worker-0", "mch_3", "c3", false).is_err(),
            "3rd on worker-0 must be blocked"
        );
        // worker-1 is independent and still has full concurrency!
        let p3 = g
            .try_acquire("worker-1", "mch_4", "c4", false)
            .expect("w1 slot 1");
        assert_eq!(g.active_shadow_count(), 3);
        assert_eq!(g.active_shadow_count_for_worker("worker-0"), 2);
        assert_eq!(g.active_shadow_count_for_worker("worker-1"), 1);

        // Low RAM on worker-1 must NOT block worker-0
        g.update_host_free_ram_ratio("worker-1", 0.05);
        assert!(g.try_acquire("worker-1", "mch_5", "c5", false).is_err());
        drop(p1);
        let _p1_manual = g
            .try_acquire("worker-0", "mch_1", "c6", true)
            .expect("worker-0 unaffected by worker-1 RAM");
        drop(p2);
        drop(p3);

        // Clearing cooldown allows immediate non-manual re-acquire after transient pre-observe failure
        drop(_p1_manual);
        assert!(g.try_acquire("worker-0", "mch_1", "c7", false).is_err());
        g.clear_cooldown("mch_1");
        let _p_retry = g
            .try_acquire("worker-0", "mch_1", "c7", false)
            .expect("cooldown cleared");
        g.prune_expired();
    }
}

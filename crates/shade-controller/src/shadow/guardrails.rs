use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use shade_common::{AuditEntry, Result, ShadeError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::db::ShadeDb;
use crate::virtax::VirtaxClient;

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

/// Anti-DoS & Resource Guardrails for Shadow-Forking (spec.md Section 5.4):
///   - Strict per-worker concurrency semaphore (`max_concurrent_shadows_per_worker = 2`)
///   - Host free RAM ratio guard (`>= 15%`)
///   - Per-VM fork cooldown (`300s`) and cleared-FP suppression (`30m`)
///   - Independent 45s hard TTL watchdog sweeping any aged `shade.role=shadow` VM
///   - Startup orphan sweeper destroying any leftover shadow clones after crash/SIGKILL
#[derive(Clone)]
pub struct ShadowGuardrails {
    cfg: GuardrailConfig,
    sem: Arc<Semaphore>,
    inner: Arc<Mutex<GuardrailState>>,
}

#[derive(Default)]
struct GuardrailState {
    last_fork_at: HashMap<String, Instant>,
    fp_suppressed_until: HashMap<String, Instant>,
    active_parent_vms: HashMap<String, String>, // parent_machine_id -> case_id
    active_shadow_count: usize,
    last_host_free_ram_ratio: f64,
}

impl ShadowGuardrails {
    pub fn new(cfg: GuardrailConfig) -> Self {
        let sem = Arc::new(Semaphore::new(cfg.max_concurrent_shadows_per_worker.max(1)));
        let inner = Arc::new(Mutex::new(GuardrailState {
            last_host_free_ram_ratio: 1.0,
            ..Default::default()
        }));
        Self { cfg, sem, inner }
    }

    pub fn config(&self) -> &GuardrailConfig {
        &self.cfg
    }

    pub fn update_host_free_ram_ratio(&self, ratio: f64) {
        let mut s = self.inner.lock().expect("guardrail lock");
        s.last_host_free_ram_ratio = ratio.clamp(0.0, 1.0);
    }

    pub fn active_shadow_count(&self) -> usize {
        self.inner
            .lock()
            .expect("guardrail lock")
            .active_shadow_count
    }

    /// Attempt to acquire a Shadow-Fork slot. `manual_override` bypasses cooldown/suppression
    /// (for explicit `shade-ctl fork`), while STILL enforcing concurrency & memory safety caps!
    pub fn try_acquire(
        &self,
        parent_machine_id: &str,
        case_id: &str,
        manual_override: bool,
    ) -> Result<ShadowPermit> {
        let mut s = self.inner.lock().expect("guardrail lock");

        if s.active_parent_vms.contains_key(parent_machine_id) {
            return Err(ShadeError::Guardrail(format!(
                "shadow verification already in progress for {parent_machine_id}"
            )));
        }

        if s.last_host_free_ram_ratio < self.cfg.min_host_free_ram_ratio {
            return Err(ShadeError::Guardrail(format!(
                "worker free RAM {:.1}% below minimum {:.1}%",
                s.last_host_free_ram_ratio * 100.0,
                self.cfg.min_host_free_ram_ratio * 100.0
            )));
        }

        if !manual_override {
            let now = Instant::now();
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

        let permit = self.sem.clone().try_acquire_owned().map_err(|_| {
            ShadeError::Guardrail(format!(
                "max_concurrent_shadows_per_worker ({}) reached",
                self.cfg.max_concurrent_shadows_per_worker
            ))
        })?;

        s.active_parent_vms
            .insert(parent_machine_id.to_string(), case_id.to_string());
        s.last_fork_at
            .insert(parent_machine_id.to_string(), Instant::now());
        s.active_shadow_count += 1;

        Ok(ShadowPermit {
            _permit: permit,
            parent_machine_id: parent_machine_id.to_string(),
            inner: self.inner.clone(),
        })
    }

    pub fn suppress_false_positive(&self, parent_machine_id: &str) {
        let mut s = self.inner.lock().expect("guardrail lock");
        s.fp_suppressed_until.insert(
            parent_machine_id.to_string(),
            Instant::now() + Duration::from_secs(self.cfg.false_positive_suppress_sec),
        );
    }

    /// Startup Orphan Sweeper: unconditionally destroys any leftover `shade.role=shadow` machines.
    pub async fn sweep_orphans(virtax: &dyn VirtaxClient, db: &ShadeDb) -> usize {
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
                let _ = db.insert_audit(&AuditEntry {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    actor: "shade-orphan-sweeper".into(),
                    action: "destroy_orphan_shadow".into(),
                    machine_id: m.shadow_parent_id(),
                    case_id: m.shadow_case_id(),
                    details: serde_json::json!({ "shadow_machine_id": m.id }),
                });
            }
        }
        if swept > 0 {
            tracing::info!(swept, "startup orphan sweeper cleaned up shadow clones");
        }
        swept
    }

    /// Independent 45s Hard TTL Watchdog: destroys any `shade.role=shadow` VM older than `hard_ttl_sec`.
    pub fn spawn_ttl_watchdog(
        virtax: Arc<dyn VirtaxClient>,
        db: ShadeDb,
        hard_ttl_sec: u64,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                let Ok(machines) = virtax.list_machines().await else {
                    continue;
                };
                let now = Utc::now();
                for m in machines {
                    if !m.is_shadow_clone() {
                        continue;
                    }
                    let age_sec = m
                        .made_at
                        .map(|t| (now - t).num_seconds().max(0) as u64)
                        .unwrap_or(0);
                    if age_sec > hard_ttl_sec {
                        tracing::error!(
                            shadow_machine_id = %m.id,
                            age_sec,
                            hard_ttl_sec,
                            "hard TTL watchdog destroying overdue shadow clone!"
                        );
                        if virtax.destroy_machine_and_disks(&m.id).await.is_ok() {
                            let _ = db.insert_audit(&AuditEntry {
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
                            });
                        }
                    }
                }
            }
        })
    }
}

pub struct ShadowPermit {
    _permit: OwnedSemaphorePermit,
    parent_machine_id: String,
    inner: Arc<Mutex<GuardrailState>>,
}

impl Drop for ShadowPermit {
    fn drop(&mut self) {
        let mut s = self.inner.lock().expect("guardrail lock");
        s.active_parent_vms.remove(&self.parent_machine_id);
        s.active_shadow_count = s.active_shadow_count.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_max_concurrent_shadows_and_cooldown() {
        let g = ShadowGuardrails::new(GuardrailConfig {
            max_concurrent_shadows_per_worker: 2,
            ..Default::default()
        });
        let p1 = g.try_acquire("mch_1", "c1", false).expect("slot 1");
        let p2 = g.try_acquire("mch_2", "c2", false).expect("slot 2");
        assert!(
            g.try_acquire("mch_3", "c3", false).is_err(),
            "3rd must be blocked"
        );
        assert_eq!(g.active_shadow_count(), 2);
        drop(p1);
        assert_eq!(g.active_shadow_count(), 1);
        // Cooldown prevents immediate re-fork of mch_1
        assert!(g.try_acquire("mch_1", "c4", false).is_err());
        // Manual override bypasses cooldown when slot is free
        let _p1_manual = g.try_acquire("mch_1", "c4", true).expect("manual override");
        drop(p2);
    }
}

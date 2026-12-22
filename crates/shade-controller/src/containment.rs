use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use shade_common::{
    AuditEntry, EgressPolicy, EgressSnapshot, PolicyMode, Result, ShadeError, ThreatClass,
};
use shade_core::policy::{
    ContainmentProfileConfig, describe_egress_policy, select_containment_policy,
};
use uuid::Uuid;

use crate::db::ShadeDb;
use crate::virtax::VirtaxClient;

/// Graduated, reversible, multi-NIC Virtax egress containment engine (spec.md Section 5.5).
///
/// HARD SAFETY INVARIANTS:
///   - NEVER auto-destroys production tenant VMs.
///   - ALWAYS snapshots EVERY attached NIC's exact prior Virtax egress policy into SQLite
///     BEFORE mutating any NIC egress.
///   - One-click `restore_machine` reverts EVERY snapshotted NIC cleanly.
#[derive(Clone)]
pub struct ContainmentEngine {
    virtax: Arc<dyn VirtaxClient>,
    db: ShadeDb,
    profile_cfg: ContainmentProfileConfig,
    webhook_url: Option<String>,
    http: reqwest::Client,
}

impl ContainmentEngine {
    pub fn new(
        virtax: Arc<dyn VirtaxClient>,
        db: ShadeDb,
        profile_cfg: ContainmentProfileConfig,
        webhook_url: Option<String>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        Self {
            virtax,
            db,
            profile_cfg,
            webhook_url,
            http,
        }
    }

    pub fn resolve_policy(
        global: PolicyMode,
        scoped: &BTreeMap<String, PolicyMode>,
        vm_labels: &BTreeMap<String, String>,
    ) -> PolicyMode {
        for (k, v) in vm_labels {
            let selector = format!("{k}={v}");
            if let Some(&mode) = scoped.get(&selector) {
                return mode;
            }
        }
        global
    }

    /// Snapshot ALL attached NICs on the VM into SQLite and apply surgical class-specific
    /// (or explicit operator-chosen) egress containment to every NIC.
    #[allow(clippy::too_many_arguments)]
    pub async fn contain_machine(
        &self,
        machine_id: &str,
        actor: &str,
        reason: &str,
        threat_class: ThreatClass,
        target_policy: Option<EgressPolicy>,
        forensic_point_id: Option<String>,
        case_id: Option<String>,
    ) -> Result<Vec<EgressSnapshot>> {
        let machine = self.virtax.get_machine(machine_id).await?;
        if machine.nets.is_empty() {
            return Err(ShadeError::NotFound(format!(
                "machine {machine_id} has no attached net devices"
            )));
        }

        let existing_by_net: BTreeMap<String, EgressSnapshot> = self
            .db
            .get_active_egress_snapshots_async(machine_id.to_string())
            .await?
            .into_iter()
            .map(|s| (s.net_name.clone(), s))
            .collect();

        let (profile_name, default_policy) =
            select_containment_policy(threat_class, &self.profile_cfg);
        let contained_policy = target_policy.unwrap_or(default_policy);

        let mut snapshots = Vec::with_capacity(machine.nets.len());
        let mut diffs = Vec::with_capacity(machine.nets.len());

        for net in &machine.nets {
            let prior_policy = existing_by_net
                .get(&net.name)
                .map(|s| s.prior_policy.clone())
                .unwrap_or_else(|| net.egress.clone());

            let diff = format!(
                "{}: {} -> {}",
                net.name,
                describe_egress_policy(&prior_policy),
                describe_egress_policy(&contained_policy)
            );
            diffs.push(diff.clone());

            let snapshot = EgressSnapshot {
                machine_id: machine_id.to_string(),
                net_name: net.name.clone(),
                prior_policy: prior_policy.clone(),
                contained_policy: contained_policy.clone(),
                profile_name: Some(profile_name.to_string()),
                egress_diff: Some(diff),
                forensic_point_id: forensic_point_id.clone(),
                case_id: case_id.clone(),
                contained_at: Utc::now(),
                restored_at: None,
            };

            // 1. Persist prior rules BEFORE mutating Virtax!
            let had_prior_snapshot = existing_by_net.get(&net.name).cloned();
            self.db.save_egress_snapshot_async(snapshot.clone()).await?;

            // 2. Apply surgical egress tightening via Virtax API on EVERY NIC.
            // If Virtax rejects this NIC, roll back its SQLite snapshot so we never claim
            // an un-updated NIC is contained!
            if let Err(err) = self
                .virtax
                .set_machine_egress(machine_id, &net.name, contained_policy.clone())
                .await
            {
                if let Some(prev_snap) = had_prior_snapshot {
                    let _ = self.db.save_egress_snapshot_async(prev_snap).await;
                } else {
                    let _ = self
                        .db
                        .delete_egress_snapshot_async(machine_id.to_string(), net.name.clone())
                        .await;
                }
                return Err(err);
            }

            snapshots.push(snapshot);
        }

        let audit = AuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            action: "contain_egress".to_string(),
            machine_id: Some(machine_id.to_string()),
            case_id: case_id.clone(),
            details: serde_json::json!({
                "nics_contained": snapshots.len(),
                "profile": profile_name,
                "reason": reason,
                "egress_diffs": diffs,
                "forensic_point_id": forensic_point_id,
            }),
        };
        let _ = self.db.insert_audit_async(audit.clone()).await;
        self.emit_webhook(&audit).await;

        tracing::warn!(
            machine_id = %machine_id,
            nics = snapshots.len(),
            profile = profile_name,
            actor = %actor,
            reason = %reason,
            "applied reversible multi-NIC Virtax egress containment"
        );
        Ok(snapshots)
    }

    /// Restore the exact pre-containment Virtax egress rules across EVERY snapshotted NIC.
    pub async fn restore_machine(
        &self,
        machine_id: &str,
        actor: &str,
    ) -> Result<Vec<EgressSnapshot>> {
        let mut snaps = self
            .db
            .get_active_egress_snapshots_async(machine_id.to_string())
            .await?;
        if snaps.is_empty() {
            return Err(ShadeError::NotFound(format!(
                "no active containment snapshot found for machine {machine_id}"
            )));
        }

        let mut diffs = Vec::with_capacity(snaps.len());
        for snap in &mut snaps {
            self.virtax
                .set_machine_egress(machine_id, &snap.net_name, snap.prior_policy.clone())
                .await?;
            snap.restored_at = Some(Utc::now());
            diffs.push(format!(
                "{}: {} -> {}",
                snap.net_name,
                describe_egress_policy(&snap.contained_policy),
                describe_egress_policy(&snap.prior_policy)
            ));
        }

        self.db
            .mark_egress_restored_async(machine_id.to_string())
            .await?;

        let audit = AuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            action: "restore_egress".to_string(),
            machine_id: Some(machine_id.to_string()),
            case_id: snaps.first().and_then(|s| s.case_id.clone()),
            details: serde_json::json!({
                "nics_restored": snaps.len(),
                "egress_diffs": diffs,
            }),
        };
        let _ = self.db.insert_audit_async(audit.clone()).await;
        self.emit_webhook(&audit).await;

        tracing::info!(
            machine_id = %machine_id,
            nics = snaps.len(),
            actor = %actor,
            "restored original Virtax egress rules across all NICs"
        );
        Ok(snaps)
    }

    async fn emit_webhook(&self, entry: &AuditEntry) {
        let Some(ref url) = self.webhook_url else {
            return;
        };
        if let Err(err) = self.http.post(url).json(entry).send().await {
            tracing::warn!(error = %err, "failed to deliver containment webhook");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtax::{MockVirtaxClient, NetAttachment};

    #[tokio::test]
    async fn multi_nic_contain_and_restore_reverts_all_nics_with_diffs() {
        let mock = Arc::new(MockVirtaxClient::new());
        mock.seed_production_vm("mch_multi", "tenant-dual-nic", "10.64.0.5", None);
        // Attach a second NIC (`eth1`) to verify zero multi-NIC bypass
        mock.add_nic_to_vm(
            "mch_multi",
            NetAttachment {
                name: "eth1".into(),
                network_id: "net_internal".into(),
                address: "10.64.1.5".into(),
                egress: EgressPolicy::Everything,
            },
        );
        let db = ShadeDb::open_in_memory().unwrap();
        let cfg = ContainmentProfileConfig {
            safe_allowlist_cidrs: vec!["10.64.0.2/32".into()],
            miner_allow_safe_https: true,
        };
        let eng = ContainmentEngine::new(mock.clone(), db, cfg, None);

        let snaps = eng
            .contain_machine(
                "mch_multi",
                "operator",
                "confirmed c2_beacon",
                ThreatClass::C2Beacon,
                None,
                Some("pnt_forensic".into()),
                Some("case_1".into()),
            )
            .await
            .unwrap();
        assert_eq!(snaps.len(), 2, "must contain both eth0 and eth1");
        assert!(snaps[0].egress_diff.as_deref().unwrap().contains("->"));

        let vm = mock.get_machine("mch_multi").await.unwrap();
        for net in &vm.nets {
            assert_ne!(net.egress, EgressPolicy::Everything);
        }

        let restored = eng.restore_machine("mch_multi", "operator").await.unwrap();
        assert_eq!(restored.len(), 2);
        let vm_after = mock.get_machine("mch_multi").await.unwrap();
        for net in &vm_after.nets {
            assert_eq!(net.egress, EgressPolicy::Everything);
        }
    }

    #[tokio::test]
    async fn partial_multi_nic_failure_rolls_back_failed_nic_snapshot() {
        let mock = Arc::new(MockVirtaxClient::new());
        mock.seed_production_vm("mch_part", "tenant-partial", "10.64.0.9", None);
        mock.add_nic_to_vm(
            "mch_part",
            NetAttachment {
                name: "eth1".into(),
                network_id: "net_internal".into(),
                address: "10.64.1.9".into(),
                egress: EgressPolicy::Everything,
            },
        );
        mock.fail_egress_for_net("eth1");

        let db = ShadeDb::open_in_memory().unwrap();
        let eng = ContainmentEngine::new(
            mock.clone(),
            db.clone(),
            ContainmentProfileConfig::default(),
            None,
        );
        let res = eng
            .contain_machine(
                "mch_part",
                "operator",
                "test partial failure",
                ThreatClass::NetScanner,
                None,
                None,
                None,
            )
            .await;
        assert!(res.is_err(), "eth1 error must propagate");

        // eth0 succeeded and stays snapshotted; eth1 failed and MUST NOT remain in SQLite
        let snaps = db.get_active_egress_snapshots("mch_part").unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].net_name, "eth0");
    }
}

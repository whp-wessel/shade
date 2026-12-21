use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use shade_common::{
    AuditEntry, EgressPolicy, EgressSnapshot, PolicyMode, Result, ShadeError,
};
use uuid::Uuid;

use crate::db::ShadeDb;
use crate::virtax::VirtaxClient;

/// Graduated, reversible Virtax egress containment engine (spec.md Section 5.5).
///
/// HARD SAFETY INVARIANT:
///   - NEVER auto-destroys production tenant VMs.
///   - ALWAYS snapshots the exact prior Virtax egress policy into SQLite BEFORE mutating egress.
///   - One-click `restore_machine` reverts the exact prior egress rules cleanly.
#[derive(Clone)]
pub struct ContainmentEngine {
    virtax: Arc<dyn VirtaxClient>,
    db: ShadeDb,
    webhook_url: Option<String>,
    http: reqwest::Client,
}

impl ContainmentEngine {
    pub fn new(virtax: Arc<dyn VirtaxClient>, db: ShadeDb, webhook_url: Option<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        Self {
            virtax,
            db,
            webhook_url,
            http,
        }
    }

    /// Resolve effective policy mode for a VM given global & label-scoped overrides (e.g. `tier=free`).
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

    /// Snapshot current Virtax egress rules into SQLite and apply restrictive containment policy.
    pub async fn contain_machine(
        &self,
        machine_id: &str,
        actor: &str,
        reason: &str,
        target_policy: Option<EgressPolicy>,
        forensic_point_id: Option<String>,
        case_id: Option<String>,
    ) -> Result<EgressSnapshot> {
        let machine = self.virtax.get_machine(machine_id).await?;
        let primary_net = machine.primary_net().ok_or_else(|| {
            ShadeError::NotFound(format!("machine {machine_id} has no attached net device"))
        })?;

        let net_name = primary_net.name.clone();
        // Preserve the original pre-containment policy if already contained once
        let prior_policy = match self.db.get_active_egress_snapshot(machine_id)? {
            Some(existing) => existing.prior_policy,
            None => primary_net.egress.clone(),
        };

        let contained_policy = target_policy.unwrap_or(EgressPolicy::Nothing);
        let snapshot = EgressSnapshot {
            machine_id: machine_id.to_string(),
            net_name: net_name.clone(),
            prior_policy: prior_policy.clone(),
            contained_policy: contained_policy.clone(),
            forensic_point_id: forensic_point_id.clone(),
            case_id: case_id.clone(),
            contained_at: Utc::now(),
            restored_at: None,
        };

        // 1. Persist prior rules BEFORE mutating Virtax!
        self.db.save_egress_snapshot(&snapshot)?;

        // 2. Apply surgical egress tightening via Virtax API
        self.virtax
            .set_machine_egress(machine_id, &net_name, contained_policy.clone())
            .await?;

        let audit = AuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            action: "contain_egress".to_string(),
            machine_id: Some(machine_id.to_string()),
            case_id: case_id.clone(),
            details: serde_json::json!({
                "net_name": net_name,
                "reason": reason,
                "prior_policy": prior_policy,
                "contained_policy": contained_policy,
                "forensic_point_id": forensic_point_id,
            }),
        };
        let _ = self.db.insert_audit(&audit);
        self.emit_webhook(&audit).await;

        tracing::warn!(
            machine_id = %machine_id,
            net = %net_name,
            actor = %actor,
            reason = %reason,
            "applied reversible Virtax egress containment"
        );
        Ok(snapshot)
    }

    /// Restore the exact pre-containment Virtax egress rules saved in SQLite.
    pub async fn restore_machine(&self, machine_id: &str, actor: &str) -> Result<EgressSnapshot> {
        let mut snap = self
            .db
            .get_active_egress_snapshot(machine_id)?
            .ok_or_else(|| {
                ShadeError::NotFound(format!(
                    "no active containment snapshot found for machine {machine_id}"
                ))
            })?;

        self.virtax
            .set_machine_egress(machine_id, &snap.net_name, snap.prior_policy.clone())
            .await?;

        self.db.mark_egress_restored(machine_id)?;
        snap.restored_at = Some(Utc::now());

        let audit = AuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            action: "restore_egress".to_string(),
            machine_id: Some(machine_id.to_string()),
            case_id: snap.case_id.clone(),
            details: serde_json::json!({
                "net_name": snap.net_name,
                "restored_policy": snap.prior_policy,
            }),
        };
        let _ = self.db.insert_audit(&audit);
        self.emit_webhook(&audit).await;

        tracing::info!(
            machine_id = %machine_id,
            net = %snap.net_name,
            actor = %actor,
            "restored original Virtax egress rules"
        );
        Ok(snap)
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
    use crate::virtax::MockVirtaxClient;

    #[tokio::test]
    async fn contain_and_restore_reverts_exact_prior_egress() {
        let mock = Arc::new(MockVirtaxClient::new());
        mock.seed_production_vm("mch_1", "tenant-app", "10.64.0.5", None);
        let db = ShadeDb::open_in_memory().unwrap();
        let eng = ContainmentEngine::new(mock.clone(), db, None);

        let snap = eng
            .contain_machine(
                "mch_1",
                "operator",
                "confirmed cryptominer",
                None,
                Some("pnt_forensic".into()),
                Some("case_1".into()),
            )
            .await
            .unwrap();
        assert_eq!(snap.prior_policy, EgressPolicy::Everything);
        assert_eq!(
            mock.get_machine("mch_1")
                .await
                .unwrap()
                .primary_net()
                .unwrap()
                .egress,
            EgressPolicy::Nothing
        );

        let restored = eng.restore_machine("mch_1", "operator").await.unwrap();
        assert!(restored.restored_at.is_some());
        assert_eq!(
            mock.get_machine("mch_1")
                .await
                .unwrap()
                .primary_net()
                .unwrap()
                .egress,
            EgressPolicy::Everything
        );
    }
}

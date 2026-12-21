pub mod live;
pub mod mock;

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shade_common::{
    EgressPolicy, EgressRuleSpec, LABEL_SHADE_CASE, LABEL_SHADE_PARENT, LABEL_SHADE_ROLE,
    LABEL_SHADE_ROLE_SHADOW, Result, ShadeError,
};

pub use live::LiveVirtaxClient;
pub use mock::MockVirtaxClient;

/// Default timeout for Virtax control-plane operations.
pub const DEFAULT_VIRTAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Default quarantine network name and CIDR block (lies inside Virtax's default 10.64.0.0/10 block).
pub const QUARANTINE_NETWORK_NAME: &str = "shade-quarantine";
pub const QUARANTINE_NETWORK_CIDR: &str = "10.70.254.0/24";

/// Summary of a Virtax machine returned by `VirtaxClient`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInfo {
    pub id: String,
    pub name: String,
    pub worker: String,
    pub phase: String,
    pub labels: BTreeMap<String, String>,
    pub source_point_id: Option<String>,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub nets: Vec<NetAttachment>,
    pub made_at: Option<DateTime<Utc>>,
}

impl MachineInfo {
    pub fn is_shadow_clone(&self) -> bool {
        self.labels
            .get(LABEL_SHADE_ROLE)
            .is_some_and(|v| v == LABEL_SHADE_ROLE_SHADOW)
    }

    pub fn shadow_parent_id(&self) -> Option<String> {
        self.labels.get(LABEL_SHADE_PARENT).cloned()
    }

    pub fn shadow_case_id(&self) -> Option<String> {
        self.labels.get(LABEL_SHADE_CASE).cloned()
    }

    pub fn primary_net(&self) -> Option<&NetAttachment> {
        self.nets.first()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetAttachment {
    pub name: String,
    pub network_id: String,
    pub address: String,
    pub egress: EgressPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointCapture {
    pub point_id: String,
    pub boot_disk_id: String,
    pub capture_latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowBootRequest {
    pub point_id: String,
    pub boot_disk_id: String,
    pub parent_machine_id: String,
    pub case_id: String,
    pub quarantine_network_id: String,
    pub quarantine_egress: EgressPolicy,
    pub net_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowBootResult {
    pub shadow_machine_id: String,
    pub copied_disk_id: String,
    pub shadow_ip: String,
    pub boot_latency_ms: u64,
}

/// Hard safety invariant verifier: NEVER allow booting a shadow clone unless the egress policy
/// strictly blocks all public internet CIDRs (`0.0.0.0/0`) and allows ONLY the configured
/// `shade-sinkhole` target CIDR (or denies all egress via `EgressPolicy::Nothing`).
pub fn verify_quarantine_egress_policy(
    policy: &EgressPolicy,
    allowed_sinkhole_cidr: Option<&str>,
) -> Result<()> {
    match policy {
        EgressPolicy::Nothing => Ok(()),
        EgressPolicy::Everything => Err(ShadeError::QuarantineSafety(
            "refusing shadow clone with EgressPolicy::Everything (public internet escape risk)"
                .into(),
        )),
        EgressPolicy::Rules { rules } => {
            if rules.is_empty() {
                return Err(ShadeError::QuarantineSafety(
                    "quarantine egress rules are empty; Virtax allows unmatched traffic by default"
                        .into(),
                ));
            }
            let mut has_catchall_deny = false;
            for rule in rules {
                if rule.allow {
                    let Some(expected) = allowed_sinkhole_cidr else {
                        return Err(ShadeError::QuarantineSafety(format!(
                            "allow rule to '{}' present when no sinkhole CIDR is configured",
                            rule.to_cidr
                        )));
                    };
                    if rule.to_cidr != expected {
                        return Err(ShadeError::QuarantineSafety(format!(
                            "disallowed CIDR '{}' in quarantine allow rule; only '{}' permitted",
                            rule.to_cidr, expected
                        )));
                    }
                    if is_broad_cidr(&rule.to_cidr) {
                        return Err(ShadeError::QuarantineSafety(format!(
                            "sinkhole allow CIDR '{}' is too broad",
                            rule.to_cidr
                        )));
                    }
                } else if rule.to_cidr == "0.0.0.0/0"
                    && rule.protocol.is_none()
                    && rule.ports.is_empty()
                {
                    has_catchall_deny = true;
                }
            }
            if !has_catchall_deny {
                return Err(ShadeError::QuarantineSafety(
                    "quarantine egress rules lack unconditional catch-all deny for 0.0.0.0/0"
                        .into(),
                ));
            }
            Ok(())
        }
    }
}

fn is_broad_cidr(cidr: &str) -> bool {
    match cidr.split_once('/') {
        Some((_, prefix)) => prefix.parse::<u8>().map(|p| p < 24).unwrap_or(true),
        None => true,
    }
}

/// Helper to build a verified quarantine egress policy allowing only `sinkhole_ip/32` (or deny-all).
pub fn build_quarantine_egress(sinkhole_cidr: Option<&str>) -> EgressPolicy {
    match sinkhole_cidr {
        Some(cidr) => EgressPolicy::Rules {
            rules: vec![
                EgressRuleSpec {
                    allow: true,
                    to_cidr: cidr.to_string(),
                    protocol: None,
                    ports: Vec::new(),
                },
                EgressRuleSpec {
                    allow: false,
                    to_cidr: "0.0.0.0/0".to_string(),
                    protocol: None,
                    ports: Vec::new(),
                },
            ],
        },
        None => EgressPolicy::Nothing,
    }
}

/// Clean abstraction over all Virtax control-plane operations (spec.md Section 4.1 #3).
/// Enforces zero-inspection by design: NEVER exposes `exec` or `fs` calls!
#[async_trait]
pub trait VirtaxClient: Send + Sync {
    async fn list_machines(&self) -> Result<Vec<MachineInfo>>;
    async fn get_machine(&self, machine_id: &str) -> Result<MachineInfo>;
    async fn ensure_quarantine_network(&self, name: &str, cidr: &str) -> Result<String>;
    async fn capture_point(&self, machine_id: &str, point_name: &str) -> Result<PointCapture>;
    async fn boot_shadow_clone(
        &self,
        req: ShadowBootRequest,
        allowed_sinkhole_cidr: Option<&str>,
    ) -> Result<ShadowBootResult>;
    async fn set_machine_egress(
        &self,
        machine_id: &str,
        net_name: &str,
        policy: EgressPolicy,
    ) -> Result<MachineInfo>;
    async fn destroy_machine_and_disks(&self, machine_id: &str) -> Result<()>;
    async fn delete_point(&self, point_id: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_verifier_rejects_everything_and_missing_catchall() {
        assert!(verify_quarantine_egress_policy(&EgressPolicy::Everything, None).is_err());
        assert!(verify_quarantine_egress_policy(&EgressPolicy::Nothing, None).is_ok());

        let missing_deny = EgressPolicy::Rules {
            rules: vec![EgressRuleSpec {
                allow: true,
                to_cidr: "10.70.254.1/32".into(),
                protocol: None,
                ports: vec![],
            }],
        };
        assert!(verify_quarantine_egress_policy(&missing_deny, Some("10.70.254.1/32")).is_err());

        let valid = build_quarantine_egress(Some("10.70.254.1/32"));
        assert!(verify_quarantine_egress_policy(&valid, Some("10.70.254.1/32")).is_ok());
        assert!(verify_quarantine_egress_policy(&valid, Some("10.70.254.2/32")).is_err());
    }
}

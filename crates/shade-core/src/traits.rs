use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shade_common::{
    AuditEntry, EgressPolicy, EgressRuleSpec, FeatureIngestBatch, LABEL_SHADE_CASE,
    LABEL_SHADE_PARENT, LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW, Result, ShadeError, ShadowCase,
    SinkholeEvent,
};

/// Default quarantine network name and CIDR block (lies inside Virtax's default 10.64.0.0/10 block).
pub const QUARANTINE_NETWORK_NAME: &str = "shade-quarantine";
pub const QUARANTINE_NETWORK_CIDR: &str = "10.70.254.0/24";

/// Summary of a Virtax machine returned by [`VirtaxControlPlane`].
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
                    if has_catchall_deny {
                        return Err(ShadeError::QuarantineSafety(format!(
                            "allow rule to '{}' appears after catch-all deny 0.0.0.0/0",
                            rule.to_cidr
                        )));
                    }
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
                    if !is_single_host_ipv4_cidr(&rule.to_cidr) {
                        return Err(ShadeError::QuarantineSafety(format!(
                            "sinkhole allow CIDR '{}' must be a valid single-host IPv4 /32",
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

fn is_single_host_ipv4_cidr(cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    prefix == 32 && !ip.is_unspecified() && !ip.is_broadcast()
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

/// Embeddable telemetry source abstraction (implemented by `shade-agent` standalone or
/// natively inside `virtax-worker` without `/proc` scraping).
#[async_trait]
pub trait TelemetrySource: Send + Sync {
    async fn next_batch(&mut self) -> Result<Option<FeatureIngestBatch>>;
}

/// Embeddable Virtax control-plane abstraction consumed directly by `shade-core::shadow`
/// and implemented by `shade-controller`'s `LiveVirtaxClient` / `MockVirtaxClient` (or natively
/// inside `virtax-ctl`).
///
/// Enforces zero-inspection by design: NEVER exposes `exec` or `fs` APIs.
#[async_trait]
pub trait VirtaxControlPlane: Send + Sync {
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

/// Embeddable async persistence boundary for Shadow-Fork cases, audit entries, and
/// batched sinkhole event records (implemented by `ShadeDb` in `shade-controller` or a
/// native Virtax metadata store).
#[async_trait]
pub trait CaseStore: Send + Sync {
    async fn upsert_case(&self, case: ShadowCase) -> Result<()>;
    async fn get_case(&self, case_id: &str) -> Result<Option<ShadowCase>>;
    async fn insert_audit(&self, entry: AuditEntry) -> Result<()>;
    async fn insert_sinkhole_events_batch(&self, events: Vec<SinkholeEvent>) -> Result<()>;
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

        // Reject broad /24, unspecified 0.0.0.0/32, IPv6, and deny-before-allow ordering
        let broad = build_quarantine_egress(Some("198.18.254.0/24"));
        assert!(verify_quarantine_egress_policy(&broad, Some("198.18.254.0/24")).is_err());
        let unspec = build_quarantine_egress(Some("0.0.0.0/32"));
        assert!(verify_quarantine_egress_policy(&unspec, Some("0.0.0.0/32")).is_err());
        let v6 = build_quarantine_egress(Some("::/0"));
        assert!(verify_quarantine_egress_policy(&v6, Some("::/0")).is_err());
        let wrong_order = EgressPolicy::Rules {
            rules: vec![
                EgressRuleSpec {
                    allow: false,
                    to_cidr: "0.0.0.0/0".into(),
                    protocol: None,
                    ports: vec![],
                },
                EgressRuleSpec {
                    allow: true,
                    to_cidr: "198.18.254.1/32".into(),
                    protocol: None,
                    ports: vec![],
                },
            ],
        };
        assert!(verify_quarantine_egress_policy(&wrong_order, Some("198.18.254.1/32")).is_err());
    }
}

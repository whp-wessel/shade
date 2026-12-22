use shade_common::{EgressPolicy, EgressProtocol, EgressRuleSpec, PortRangeSpec, ThreatClass};

/// Operator-configurable defaults for surgical, class-specific Virtax egress containment.
#[derive(Debug, Clone, Default)]
pub struct ContainmentProfileConfig {
    /// Optional safe internal CIDRs (e.g. control plane / IDE proxy / package mirror)
    /// preserved under `AllowlistOnly` containment so tenant debugging stays reachable.
    pub safe_allowlist_cidrs: Vec<String>,
    /// When true, `Cryptominer` containment preserves TCP 443 to `safe_allowlist_cidrs`
    /// (blocking all Stratum / non-web ports & public internet) rather than full blackout.
    pub miner_allow_safe_https: bool,
}

/// Choose a surgical, threat-class-appropriate Virtax egress policy:
/// - `NetScanner`: `EgressPolicy::Nothing` (immediate total outbound blackout)
/// - `Cryptominer`: `QuarantineNonWeb` — blocks Stratum & all external CIDRs; optionally
///   preserves HTTPS (443) to `safe_allowlist_cidrs` if configured
/// - `C2Beacon` / `DataExfil`: `AllowlistOnly` — permits ONLY `safe_allowlist_cidrs` and
///   denies `0.0.0.0/0`, falling back to `EgressPolicy::Nothing` when empty
pub fn select_containment_policy(
    class: ThreatClass,
    cfg: &ContainmentProfileConfig,
) -> (&'static str, EgressPolicy) {
    match class {
        ThreatClass::NetScanner => ("deny_all_scanner", EgressPolicy::Nothing),
        ThreatClass::Cryptominer => {
            if cfg.miner_allow_safe_https && !cfg.safe_allowlist_cidrs.is_empty() {
                let mut rules: Vec<EgressRuleSpec> = cfg
                    .safe_allowlist_cidrs
                    .iter()
                    .map(|cidr| EgressRuleSpec {
                        allow: true,
                        to_cidr: cidr.clone(),
                        protocol: Some(EgressProtocol::Tcp),
                        ports: vec![PortRangeSpec { from: 443, to: 443 }],
                    })
                    .collect();
                rules.push(EgressRuleSpec {
                    allow: false,
                    to_cidr: "0.0.0.0/0".into(),
                    protocol: None,
                    ports: vec![],
                });
                ("quarantine_non_web", EgressPolicy::Rules { rules })
            } else {
                ("deny_all_miner", EgressPolicy::Nothing)
            }
        }
        ThreatClass::C2Beacon | ThreatClass::DataExfil => {
            if !cfg.safe_allowlist_cidrs.is_empty() {
                let mut rules: Vec<EgressRuleSpec> = cfg
                    .safe_allowlist_cidrs
                    .iter()
                    .map(|cidr| EgressRuleSpec {
                        allow: true,
                        to_cidr: cidr.clone(),
                        protocol: None,
                        ports: vec![],
                    })
                    .collect();
                rules.push(EgressRuleSpec {
                    allow: false,
                    to_cidr: "0.0.0.0/0".into(),
                    protocol: None,
                    ports: vec![],
                });
                ("allowlist_only", EgressPolicy::Rules { rules })
            } else {
                ("deny_all_egress", EgressPolicy::Nothing)
            }
        }
        ThreatClass::Benign => ("deny_all_egress", EgressPolicy::Nothing),
    }
}

/// Concise human-readable summary of a Virtax `EgressPolicy` for CLI/UI `Before -> After` diffs.
pub fn describe_egress_policy(policy: &EgressPolicy) -> String {
    match policy {
        EgressPolicy::Everything => "allow 0.0.0.0/0 (everything)".into(),
        EgressPolicy::Nothing => "deny 0.0.0.0/0 (nothing)".into(),
        EgressPolicy::Rules { rules } => {
            let parts: Vec<String> = rules
                .iter()
                .map(|r| {
                    let act = if r.allow { "allow" } else { "deny" };
                    let proto = r
                        .protocol
                        .map(|p| match p {
                            EgressProtocol::Tcp => " tcp",
                            EgressProtocol::Udp => " udp",
                            EgressProtocol::Icmp => " icmp",
                        })
                        .unwrap_or("");
                    let ports = if r.ports.is_empty() {
                        String::new()
                    } else {
                        let ps: Vec<String> = r
                            .ports
                            .iter()
                            .map(|sp| {
                                if sp.from == sp.to {
                                    sp.from.to_string()
                                } else {
                                    format!("{}-{}", sp.from, sp.to)
                                }
                            })
                            .collect();
                        format!(":{}", ps.join(","))
                    };
                    format!("{act} {}{proto}{ports}", r.to_cidr)
                })
                .collect();
            format!("[{}]", parts.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surgical_profiles_preserve_allowlist_and_deny_public_internet() {
        let cfg = ContainmentProfileConfig {
            safe_allowlist_cidrs: vec!["10.64.201.2/32".into()],
            miner_allow_safe_https: true,
        };
        let (p_scan, pol_scan) = select_containment_policy(ThreatClass::NetScanner, &cfg);
        assert_eq!(p_scan, "deny_all_scanner");
        assert_eq!(pol_scan, EgressPolicy::Nothing);

        let (p_miner, pol_miner) = select_containment_policy(ThreatClass::Cryptominer, &cfg);
        assert_eq!(p_miner, "quarantine_non_web");
        assert!(describe_egress_policy(&pol_miner).contains("allow 10.64.201.2/32 tcp:443"));
        assert!(describe_egress_policy(&pol_miner).contains("deny 0.0.0.0/0"));

        let (p_c2, pol_c2) = select_containment_policy(ThreatClass::C2Beacon, &cfg);
        assert_eq!(p_c2, "allowlist_only");
        assert!(describe_egress_policy(&pol_c2).contains("allow 10.64.201.2/32"));
        assert!(describe_egress_policy(&pol_c2).contains("deny 0.0.0.0/0"));
    }
}

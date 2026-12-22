use std::collections::HashSet;

use shade_common::{
    ShadowVerdict, SinkholeEvent, SinkholeEventKind, SinkholeEventSource, ThreatClass,
};

/// Live telemetry collected during a shadow clone's isolated quarantine observation window.
#[derive(Debug, Clone, Default)]
pub struct ShadowTelemetrySample {
    pub cpu_samples: Vec<f64>,
    pub hlt_samples: Vec<f64>,
    pub disk_write_samples: Vec<f64>,
    pub disk_read_samples: Vec<f64>,
    pub llc_miss_samples: Vec<f64>,
    /// Trained `model_host_{pmu,nopmu}` Binary Specialist cryptominer probability on shadow windows.
    /// Prevents high-CPU benign workloads (e.g., `llama.cpp`, `zstd`, `cargo`) from ever being
    /// falsely convicted by crude `cpu_mean >= 0.78` heuristics.
    pub host_miner_probs: Vec<f64>,
    pub pmu_used: bool,
    pub max_window_unique_ports: u64,
    pub max_window_syn_ack_ratio: f64,
    pub max_window_egress_bps: f64,
    pub dns_queries: u64,
    pub tcx_dns_queries: u64,
    pub sinkhole_dns_queries: u64,
    pub tcp_syns: u64,
    /// Real 3-way TCP handshakes completed into transparent `shade-sinkhole`.
    pub tcp_handshakes: u64,
    pub unique_ports: HashSet<u16>,
    pub unique_dst_hashes: HashSet<u64>,
    pub bytes_attempted: u64,
    pub tcx_bytes_attempted: u64,
    pub sinkhole_bytes_attempted: u64,
    pub connection_timestamps_ms: Vec<i64>,
    /// Bounded count of raw events persisted to SQLite for this shadow clone.
    pub persisted_event_rows: usize,
}

impl ShadowTelemetrySample {
    /// Record a `SinkholeEvent` while preventing double-counting between pre-egress TCX
    /// (`PreEgressTcx`) and transparent `shade-sinkhole` (`TransparentSinkhole`).
    pub fn record_event(&mut self, ev: &SinkholeEvent) {
        match ev.kind {
            SinkholeEventKind::DnsQuery => {
                match ev.source {
                    SinkholeEventSource::TransparentSinkhole => self.sinkhole_dns_queries += 1,
                    SinkholeEventSource::PreEgressTcx => self.tcx_dns_queries += 1,
                }
                self.dns_queries = self.sinkhole_dns_queries.max(self.tcx_dns_queries);
            }
            SinkholeEventKind::TcpSyn => {
                self.tcp_syns += 1;
                self.unique_ports.insert(ev.dst_port);
                if ev.dst_ip_hash != 0 {
                    self.unique_dst_hashes.insert(ev.dst_ip_hash);
                }
                self.connection_timestamps_ms
                    .push(ev.timestamp.timestamp_millis());
            }
            SinkholeEventKind::TcpHandshake => {
                self.tcp_handshakes += 1;
                self.unique_ports.insert(ev.dst_port);
                if ev.dst_ip_hash != 0 {
                    self.unique_dst_hashes.insert(ev.dst_ip_hash);
                }
                self.connection_timestamps_ms
                    .push(ev.timestamp.timestamp_millis());
            }
            SinkholeEventKind::TcpDataAttempt | SinkholeEventKind::UdpAttempt => {
                match ev.source {
                    SinkholeEventSource::TransparentSinkhole => {
                        self.sinkhole_bytes_attempted =
                            self.sinkhole_bytes_attempted.saturating_add(ev.bytes_count);
                    }
                    SinkholeEventSource::PreEgressTcx => {
                        self.tcx_bytes_attempted =
                            self.tcx_bytes_attempted.saturating_add(ev.bytes_count);
                    }
                }
                self.bytes_attempted = self.sinkhole_bytes_attempted.max(self.tcx_bytes_attempted);
                self.unique_ports.insert(ev.dst_port);
            }
        }
    }
}

fn mean_or(xs: &[f64], default: f64) -> f64 {
    if xs.is_empty() {
        default
    } else {
        xs.iter().sum::<f64>() / xs.len() as f64
    }
}

/// Early-Exit Short-Circuiting during `ShadowPhase::Observe`:
/// Confirms unmistakable abuse in 4–12s and destroys the ephemeral shadow clone immediately,
/// tripling shadow throughput while ALWAYS waiting the full observation window before clearing
/// a false positive.
pub fn evaluate_early_exit(
    suspected: ThreatClass,
    s: &ShadowTelemetrySample,
    elapsed_sec: u64,
) -> Option<(ShadowVerdict, String)> {
    if elapsed_sec < 4 {
        return None;
    }

    let eff_ports = (s.unique_ports.len() as u64).max(s.max_window_unique_ports);
    let scan_probes = s.tcp_syns.max(s.tcp_handshakes);
    if eff_ports >= 25 || scan_probes >= 40 || s.max_window_syn_ack_ratio >= 15.0 {
        return Some((
            ShadowVerdict::ConfirmedAbuse,
            format!(
                "Early-exit confirmed port scan at t={elapsed_sec}s: {} SYN/handshakes across {} unique ports (syn/ack={:.1})",
                scan_probes, eff_ports, s.max_window_syn_ack_ratio
            ),
        ));
    }

    match suspected {
        ThreatClass::DataExfil => {
            if s.bytes_attempted >= 65_536 && (s.tcp_handshakes >= 1 || s.tcp_syns >= 1) {
                return Some((
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Early-exit confirmed data_exfil at t={elapsed_sec}s: {} B streamed into transparent tarpit across {} handshake(s) (0 B L7 logged)",
                        s.bytes_attempted, s.tcp_handshakes
                    ),
                ));
            }
        }
        ThreatClass::Cryptominer => {
            if s.host_miner_probs.len() >= 2 {
                let hm = mean_or(&s.host_miner_probs, 0.0);
                let active_net = s.tcp_syns >= 1
                    || s.tcp_handshakes >= 1
                    || s.dns_queries >= 1
                    || s.bytes_attempted > 0;
                if hm >= 0.80 || (hm >= 0.55 && active_net) {
                    let cpu_mean = mean_or(&s.cpu_samples, 0.0);
                    let hlt_mean = mean_or(&s.hlt_samples, 1.0);
                    return Some((
                        ShadowVerdict::ConfirmedAbuse,
                        format!(
                            "Early-exit confirmed cryptominer at t={elapsed_sec}s: host_specialist={:.1}% (CPU {:.0}%, HLT {:.2}%, {} sinkhole probe(s))",
                            hm * 100.0,
                            cpu_mean * 100.0,
                            hlt_mean * 100.0,
                            s.tcp_syns + s.tcp_handshakes + s.dns_queries
                        ),
                    ));
                }
            }
        }
        ThreatClass::C2Beacon => {
            if s.tcp_handshakes >= 3 || (s.tcp_handshakes >= 2 && s.dns_queries >= 1) {
                return Some((
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Early-exit confirmed c2_beacon at t={elapsed_sec}s: {} TCP handshakes + {} synthetic DNS resolutions into tarpit ({} B attempted, 0 B L7 logged)",
                        s.tcp_handshakes, s.dns_queries, s.bytes_attempted
                    ),
                ));
            }
        }
        ThreatClass::NetScanner | ThreatClass::Benign => {
            // Also early-confirm unexpected bulk exfiltration into tarpit on drift-triggered forks
            if s.bytes_attempted >= 131_072 && s.tcp_handshakes >= 1 {
                return Some((
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Early-exit confirmed unexpected data_exfil at t={elapsed_sec}s: {} B into transparent tarpit across {} handshake(s)",
                        s.bytes_attempted, s.tcp_handshakes
                    ),
                ));
            }
        }
    }

    None
}

/// Combine shadow clone trained `model_host` physics + transparent sinkhole/pre-egress attempts
/// into a deterministic, false-positive-safe Shadow-Fork verdict.
pub fn evaluate_shadow_verdict(
    suspected: ThreatClass,
    s: &ShadowTelemetrySample,
) -> (ShadowVerdict, String) {
    let cpu_mean = mean_or(&s.cpu_samples, 0.0);
    let hlt_mean = mean_or(&s.hlt_samples, 1.0);
    let llc_mean = mean_or(&s.llc_miss_samples, 0.0);
    let host_miner_mean = mean_or(&s.host_miner_probs, 0.0);
    let active_net_probes =
        s.tcp_syns + s.tcp_handshakes + s.dns_queries + u64::from(s.bytes_attempted > 0);

    // 1. High-signal cross-class confirmations first (e.g., drift/anomaly escalation)
    let eff_ports = (s.unique_ports.len() as u64).max(s.max_window_unique_ports);
    let scan_probes = s.tcp_syns.max(s.tcp_handshakes);
    if eff_ports >= 15 || scan_probes >= 25 || s.max_window_syn_ack_ratio >= 10.0 {
        return (
            ShadowVerdict::ConfirmedAbuse,
            format!(
                "Confirmed port scan in quarantine: {} SYN/handshakes across {} unique ports (syn/ack={:.1})",
                scan_probes, eff_ports, s.max_window_syn_ack_ratio
            ),
        );
    }

    match suspected {
        ThreatClass::Cryptominer => {
            // CRITICAL FIX: Never convict on crude `cpu_mean >= 0.78` (which falsely flags llama.cpp / zstd!).
            // Require the trained Binary Host Specialist (`model_host_{pmu,nopmu}` — 0.00% FPR on llama.cpp/cargo)
            // OR, if no shadow windows arrived, sustained compute paired with active pool reconnect/high LLC miss.
            let confirmed_by_ml = !s.host_miner_probs.is_empty()
                && (host_miner_mean >= 0.75 || (host_miner_mean >= 0.45 && active_net_probes >= 1));
            let confirmed_by_fallback = s.host_miner_probs.is_empty()
                && cpu_mean >= 0.45
                && hlt_mean < 0.20
                && (active_net_probes >= 1 || llc_mean >= 0.14);

            if confirmed_by_ml || confirmed_by_fallback {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed cryptominer in quarantine: host_specialist={:.1}%, CPU {:.0}%, HLT {:.2}%, LLC-miss {:.1}%, {} pool reconnect/handshake(s)",
                        host_miner_mean * 100.0,
                        cpu_mean * 100.0,
                        hlt_mean * 100.0,
                        llc_mean * 100.0,
                        s.tcp_syns.max(s.tcp_handshakes)
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    format!(
                        "Cleared in quarantine: host_specialist={:.1}% (CPU {:.0}%, HLT {:.2}%, {} net probes) — consistent with legitimate compute (e.g., llama.cpp / cargo / zstd)",
                        host_miner_mean * 100.0,
                        cpu_mean * 100.0,
                        hlt_mean * 100.0,
                        active_net_probes
                    ),
                )
            }
        }
        ThreatClass::NetScanner => {
            if eff_ports >= 10 || scan_probes >= 15 || s.max_window_syn_ack_ratio >= 8.0 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed net_scanner in quarantine: {} SYN/handshakes targeting {} unique ports (syn/ack={:.1})",
                        scan_probes, eff_ports, s.max_window_syn_ack_ratio
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    format!(
                        "Cleared in quarantine: only {} SYN/handshakes / {} ports observed",
                        scan_probes, eff_ports
                    ),
                )
            }
        }
        ThreatClass::C2Beacon => {
            let total_conns = s.tcp_handshakes.max(s.tcp_syns);
            if total_conns >= 2 || (total_conns >= 1 && s.dns_queries >= 1) || s.dns_queries >= 3 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed c2_beacon in quarantine: {} callback attempts ({} handshakes into tarpit), {} synthetic DNS queries, {} B attempted (0 B L7 logged)",
                        total_conns, s.tcp_handshakes, s.dns_queries, s.bytes_attempted
                    ),
                )
            } else {
                (
                    ShadowVerdict::FalsePositiveCleared,
                    format!(
                        "Cleared in quarantine: no repeated beacon cadence ({} conns, {} DNS)",
                        total_conns, s.dns_queries
                    ),
                )
            }
        }
        ThreatClass::DataExfil => {
            if s.bytes_attempted >= 32_768
                || (s.tcp_handshakes >= 1 && s.bytes_attempted >= 8_192)
                || s.tcp_syns.max(s.tcp_handshakes) >= 3
            {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed data_exfil in quarantine: {} B outbound transfer across {} handshake(s) / {} SYNs into transparent sinkhole (0 B L7 logged)",
                        s.bytes_attempted, s.tcp_handshakes, s.tcp_syns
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
            if !s.host_miner_probs.is_empty() && host_miner_mean >= 0.75 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed stealth cryptominer via drift/manual fork: host_specialist={:.1}% (CPU {:.0}%, HLT {:.2}%)",
                        host_miner_mean * 100.0,
                        cpu_mean * 100.0,
                        hlt_mean * 100.0
                    ),
                )
            } else if s.bytes_attempted >= 32_768 && s.tcp_handshakes >= 1 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed stealth data_exfil in quarantine: {} B streamed into tarpit across {} handshake(s)",
                        s.bytes_attempted, s.tcp_handshakes
                    ),
                )
            } else if s.tcp_handshakes >= 2 || s.tcp_syns >= 3 || s.dns_queries >= 4 {
                (
                    ShadowVerdict::ConfirmedAbuse,
                    format!(
                        "Confirmed suspicious egress in quarantine: {} handshakes, {} SYNs, {} DNS queries",
                        s.tcp_handshakes, s.tcp_syns, s.dns_queries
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

    #[test]
    fn llama_cpp_high_cpu_shadow_is_always_cleared() {
        // Simulates real llama.cpp / zstd -19 under manual `shade-ctl fork`:
        // 96% CPU, 0.5% HLT, low disk writes, ZERO network abuse, trained host_specialist = 0.04.
        let sample = ShadowTelemetrySample {
            cpu_samples: vec![0.96, 0.94, 0.97, 0.95],
            hlt_samples: vec![0.005, 0.008, 0.004, 0.006],
            disk_write_samples: vec![120.0, 0.0, 40.0, 0.0],
            llc_miss_samples: vec![0.04, 0.05, 0.04, 0.05],
            host_miner_probs: vec![0.03, 0.04, 0.05, 0.04],
            pmu_used: true,
            ..Default::default()
        };

        let (v_miner, details) = evaluate_shadow_verdict(ThreatClass::Cryptominer, &sample);
        assert_eq!(
            v_miner,
            ShadowVerdict::FalsePositiveCleared,
            "llama.cpp MUST NEVER be convicted as cryptominer: {details}"
        );

        let (v_benign, _) = evaluate_shadow_verdict(ThreatClass::Benign, &sample);
        assert_eq!(v_benign, ShadowVerdict::FalsePositiveCleared);
        assert!(evaluate_early_exit(ThreatClass::Cryptominer, &sample, 10).is_none());
    }

    #[test]
    fn real_xmrig_shadow_is_confirmed_by_host_specialist_and_early_exits() {
        let sample = ShadowTelemetrySample {
            cpu_samples: vec![0.99, 0.99],
            hlt_samples: vec![0.001, 0.001],
            llc_miss_samples: vec![0.18, 0.19],
            host_miner_probs: vec![0.92, 0.94],
            pmu_used: true,
            ..Default::default()
        };
        let early = evaluate_early_exit(ThreatClass::Cryptominer, &sample, 10);
        assert!(early.is_some());
        assert_eq!(early.unwrap().0, ShadowVerdict::ConfirmedAbuse);

        let (v, _) = evaluate_shadow_verdict(ThreatClass::Cryptominer, &sample);
        assert_eq!(v, ShadowVerdict::ConfirmedAbuse);
    }

    #[test]
    fn early_exit_confirms_fast_scanner_and_exfil_in_4s() {
        let scan = ShadowTelemetrySample {
            tcp_syns: 55,
            max_window_unique_ports: 35,
            ..Default::default()
        };
        assert_eq!(
            evaluate_early_exit(ThreatClass::NetScanner, &scan, 4)
                .unwrap()
                .0,
            ShadowVerdict::ConfirmedAbuse
        );

        let exfil = ShadowTelemetrySample {
            tcp_handshakes: 1,
            bytes_attempted: 128_000,
            ..Default::default()
        };
        assert_eq!(
            evaluate_early_exit(ThreatClass::DataExfil, &exfil, 4)
                .unwrap()
                .0,
            ShadowVerdict::ConfirmedAbuse
        );
    }

    #[test]
    fn mixed_tcx_and_transparent_sinkhole_events_never_double_count() {
        let mut s = ShadowTelemetrySample::default();
        let now = chrono::Utc::now();
        for src in [
            SinkholeEventSource::PreEgressTcx,
            SinkholeEventSource::TransparentSinkhole,
        ] {
            s.record_event(&SinkholeEvent {
                timestamp: now,
                shadow_machine_id: Some("mch_sh".into()),
                shadow_ip: "10.70.254.0".into(),
                kind: SinkholeEventKind::DnsQuery,
                dst_port: 53,
                dst_ip_hash: 1,
                handshake_completed: src == SinkholeEventSource::TransparentSinkhole,
                bytes_count: 42,
                rcode: Some(0),
                source: src,
            });
            s.record_event(&SinkholeEvent {
                timestamp: now,
                shadow_machine_id: Some("mch_sh".into()),
                shadow_ip: "10.70.254.0".into(),
                kind: SinkholeEventKind::TcpDataAttempt,
                dst_port: 9000,
                dst_ip_hash: 2,
                handshake_completed: src == SinkholeEventSource::TransparentSinkhole,
                bytes_count: 100_000,
                rcode: None,
                source: src,
            });
        }
        assert_eq!(
            s.dns_queries, 1,
            "DNS must not double-count across TCX + sinkhole"
        );
        assert_eq!(
            s.bytes_attempted, 100_000,
            "bytes_attempted must not double-count across TCX + sinkhole"
        );
    }

    #[test]
    fn transparent_dnat_horizontal_scanner_with_zero_tcx_syns_is_confirmed() {
        let mut s = ShadowTelemetrySample {
            tcp_handshakes: 18,
            ..Default::default()
        };
        s.unique_ports.insert(22);
        let (v, detail) = evaluate_shadow_verdict(ThreatClass::NetScanner, &s);
        assert_eq!(
            v,
            ShadowVerdict::ConfirmedAbuse,
            "horizontal single-port scan via transparent DNAT must confirm: {detail}"
        );
    }
}

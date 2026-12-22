use std::collections::{HashMap, HashSet, VecDeque};

use shade_common::FeatureVector;

use crate::compute::ComputeSample;
use crate::pmu::PmuSample;

/// 1-second delta snapshot from eBPF maps for a single VM TAP + VMM PID.
#[derive(Debug, Clone, Default)]
pub struct EbpfTickSample {
    pub egress_bytes: u64,
    pub egress_pkts: u64,
    pub ingress_bytes: u64,
    pub egress_pkt_size_sum: u64,
    pub egress_pkt_size_sq_sum: u64,
    pub tcp_syn: u64,
    pub tcp_ack: u64,
    pub tcp_rst: u64,
    pub dns_queries: u64,
    pub dns_nxdomain: u64,
    pub unique_dst_ips_10s: usize,
    pub unique_dst_ports_10s: usize,
    pub long_lived_low_bw_flows: usize,
    pub kvm_total_exits: u64,
    pub kvm_hlt_exits: u64,
    pub kvm_io_mmio_exits: u64,
    pub kvm_ept_npf_exits: u64,
}

#[derive(Debug, Clone)]
struct Tick {
    compute: ComputeSample,
    pmu: PmuSample,
    ebpf: EbpfTickSample,
}

/// Rolling 10s / 60s behavioral feature aggregator per tracked VM.
/// Produces exact 28-feature vectors matching spec.md Section 5.2 and `ml/pcap_to_features.py`.
#[derive(Debug, Default)]
pub struct VmWindowState {
    ticks: VecDeque<Tick>, // up to 60 1-second ticks
    sustained_high_cpu_sec: u32,
    // Peer dst_ip_hash -> timestamps (ns) of outbound TCP SYN pulses in last 60s
    syn_pulses: HashMap<u64, VecDeque<u64>>,
    // Track seen (dst_ip_hash, dst_port) sets in recent 10s for fallback cardinality
    recent_peers_10s: VecDeque<(HashSet<u64>, HashSet<u16>)>,
}

impl VmWindowState {
    pub fn push_syn_pulse(&mut self, ts_ns: u64, dst_ip_hash: u64) {
        let entry = self.syn_pulses.entry(dst_ip_hash).or_default();
        if entry.len() >= 256 {
            entry.pop_front();
        }
        entry.push_back(ts_ns);
        // Cap tracked peer keys to prevent memory bloat under massive scans
        if self.syn_pulses.len() > 2048 {
            // Retain only keys with >= 2 pulses
            self.syn_pulses.retain(|_, q| q.len() >= 2);
        }
    }

    pub fn prune_old_pulses(&mut self, now_ns: u64) {
        // Retain 90s of SYN pulses so slow stealth beacons (15s-25s interval) accumulate >= 3 intervals
        let cutoff = now_ns.saturating_sub(90_000_000_000);
        self.syn_pulses.retain(|_, q| {
            while let Some(&front) = q.front() {
                if front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    pub fn push_tick(
        &mut self,
        compute: ComputeSample,
        pmu: PmuSample,
        ebpf: EbpfTickSample,
        peer_ips_1s: HashSet<u64>,
        peer_ports_1s: HashSet<u16>,
    ) {
        if compute.cpu_util >= 0.85 {
            self.sustained_high_cpu_sec = self.sustained_high_cpu_sec.saturating_add(1);
        } else if compute.cpu_util >= 0.45 {
            // Partial decay rather than instant reset for throttled stealth miners
            self.sustained_high_cpu_sec = self.sustained_high_cpu_sec.saturating_sub(1);
        } else {
            self.sustained_high_cpu_sec = 0;
        }

        self.ticks.push_back(Tick { compute, pmu, ebpf });
        while self.ticks.len() > 60 {
            self.ticks.pop_front();
        }

        self.recent_peers_10s
            .push_back((peer_ips_1s, peer_ports_1s));
        while self.recent_peers_10s.len() > 10 {
            self.recent_peers_10s.pop_front();
        }
    }

    pub fn tick_count(&self) -> usize {
        self.ticks.len()
    }

    /// Compute the 28-feature vector over the last 10s (and 60s) of samples.
    pub fn build_feature_vector(&self, pmu_available: bool) -> FeatureVector {
        if self.ticks.is_empty() {
            return FeatureVector::default();
        }

        let n60 = self.ticks.len() as f64;
        let cpu_60s = self.ticks.iter().map(|t| t.compute.cpu_util).sum::<f64>() / n60;

        let win10_start = self.ticks.len().saturating_sub(10);
        let win10 = self.ticks.range(win10_start..);
        let n10 = (self.ticks.len() - win10_start).max(1) as f64;

        let mut cpu_sum = 0.0;
        let mut cpu_sq_sum = 0.0;
        let mut disk_r_sum = 0.0;
        let mut disk_w_sum = 0.0;
        let mut rss_g_sum = 0.0;
        let mut ipc_sum = 0.0;
        let mut llc_sum = 0.0;
        let mut br_sum = 0.0;
        let mut pmu_cnt = 0.0;

        let mut kvm_tot = 0u64;
        let mut kvm_hlt = 0u64;
        let mut kvm_io = 0u64;
        let mut kvm_ept = 0u64;

        let mut eg_bytes = 0u64;
        let mut eg_pkts = 0u64;
        let mut in_bytes = 0u64;
        let mut pkt_sum = 0u64;
        let mut pkt_sq_sum = 0u64;
        let mut syn = 0u64;
        let mut ack = 0u64;
        let mut rst = 0u64;
        let mut dns_q = 0u64;
        let mut dns_nx = 0u64;
        let mut max_uniq_ips = 0usize;
        let mut max_uniq_ports = 0usize;
        let mut max_long_lived = 0usize;

        for t in win10 {
            cpu_sum += t.compute.cpu_util;
            cpu_sq_sum += t.compute.cpu_util * t.compute.cpu_util;
            disk_r_sum += t.compute.disk_read_bps;
            disk_w_sum += t.compute.disk_write_bps;
            rss_g_sum += t.compute.rss_growth_bps;

            if pmu_available && t.pmu.ipc > 0.0 {
                ipc_sum += t.pmu.ipc;
                llc_sum += t.pmu.llc_miss_ratio;
                br_sum += t.pmu.branch_miss_ratio;
                pmu_cnt += 1.0;
            }

            kvm_tot += t.ebpf.kvm_total_exits;
            kvm_hlt += t.ebpf.kvm_hlt_exits;
            kvm_io += t.ebpf.kvm_io_mmio_exits;
            kvm_ept += t.ebpf.kvm_ept_npf_exits;

            eg_bytes += t.ebpf.egress_bytes;
            eg_pkts += t.ebpf.egress_pkts;
            in_bytes += t.ebpf.ingress_bytes;
            pkt_sum += t.ebpf.egress_pkt_size_sum;
            pkt_sq_sum += t.ebpf.egress_pkt_size_sq_sum;
            syn += t.ebpf.tcp_syn;
            ack += t.ebpf.tcp_ack;
            rst += t.ebpf.tcp_rst;
            dns_q += t.ebpf.dns_queries;
            dns_nx += t.ebpf.dns_nxdomain;
            max_uniq_ips = max_uniq_ips.max(t.ebpf.unique_dst_ips_10s);
            max_uniq_ports = max_uniq_ports.max(t.ebpf.unique_dst_ports_10s);
            max_long_lived = max_long_lived.max(t.ebpf.long_lived_low_bw_flows);
        }

        // Union recent peer sets as well
        let mut union_ips = HashSet::new();
        let mut union_ports = HashSet::new();
        for (ips, ports) in &self.recent_peers_10s {
            union_ips.extend(ips.iter().copied());
            union_ports.extend(ports.iter().copied());
        }
        let unique_ips = max_uniq_ips.max(union_ips.len()) as f64;
        let unique_ports = max_uniq_ports.max(union_ports.len()) as f64;

        let cpu_mean_10s = cpu_sum / n10;
        let cpu_var = ((cpu_sq_sum / n10) - cpu_mean_10s * cpu_mean_10s).max(0.0);
        let cpu_stddev_10s = cpu_var.sqrt();

        let disk_read_bps = disk_r_sum / n10;
        let disk_write_bps = disk_w_sum / n10;
        let disk_write_read_ratio = disk_write_bps / (disk_read_bps + 1024.0);

        let kvm_exit_rate = kvm_tot as f64 / n10;
        let kvm_denom = (kvm_tot as f64).max(1.0);
        let kvm_hlt_ratio = (kvm_hlt as f64 / kvm_denom).clamp(0.0, 1.0);
        let kvm_io_exit_ratio = (kvm_io as f64 / kvm_denom).clamp(0.0, 1.0);
        let kvm_ept_violation_rate = kvm_ept as f64 / n10;

        let (pmu_ipc, pmu_llc_miss_ratio, pmu_branch_miss_ratio) = if pmu_available && pmu_cnt > 0.0
        {
            (ipc_sum / pmu_cnt, llc_sum / pmu_cnt, br_sum / pmu_cnt)
        } else {
            (0.0, 0.0, 0.0)
        };

        let net_egress_bps = eg_bytes as f64 / n10;
        let net_ingress_bps = in_bytes as f64 / n10;
        let net_egress_ingress_ratio = (eg_bytes as f64) / (in_bytes as f64 + 1024.0);
        let net_pps_egress = eg_pkts as f64 / n10;

        let net_syn_ack_ratio = (syn as f64) / (ack as f64 + 1.0);
        let net_rst_ratio = (rst as f64) / (eg_pkts as f64 + 1.0);

        let (net_pkt_size_mean_egress, net_pkt_size_stddev_egress) = if eg_pkts > 0 {
            let mean = pkt_sum as f64 / eg_pkts as f64;
            let var = ((pkt_sq_sum as f64 / eg_pkts as f64) - mean * mean).max(0.0);
            (mean, var.sqrt())
        } else {
            (0.0, 0.0)
        };

        let net_iat_cv_60s = self.compute_best_iat_cv_60s();
        let net_dns_nxdomain_ratio = if dns_q > 0 {
            (dns_nx as f64 / dns_q as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        FeatureVector {
            cpu_util_mean_10s: cpu_mean_10s,
            cpu_util_stddev_10s: cpu_stddev_10s,
            cpu_util_mean_60s: cpu_60s,
            cpu_sustained_high_sec: self.sustained_high_cpu_sec as f64,
            kvm_exit_rate,
            kvm_hlt_ratio,
            kvm_io_exit_ratio,
            kvm_ept_violation_rate,
            pmu_ipc,
            pmu_llc_miss_ratio,
            pmu_branch_miss_ratio,
            disk_write_bps,
            disk_read_bps,
            disk_write_read_ratio,
            rss_growth_rate: rss_g_sum / n10,
            net_egress_bps,
            net_ingress_bps,
            net_egress_ingress_ratio,
            net_pps_egress,
            net_unique_dst_ips_10s: unique_ips,
            net_unique_dst_ports_10s: unique_ports,
            net_syn_ack_ratio,
            net_rst_ratio,
            net_pkt_size_mean_egress,
            net_pkt_size_stddev_egress,
            net_iat_cv_60s,
            net_dns_nxdomain_ratio,
            net_long_lived_low_bw_flows: max_long_lived as f64,
        }
    }

    /// Compute the lowest (most periodic) Inter-Arrival Time Coefficient of Variation
    /// across peers with >= 4 outbound connection starts (3+ intervals) over the last 60s.
    /// Returns 1.0 when no periodic peer exists.
    fn compute_best_iat_cv_60s(&self) -> f64 {
        let mut best_cv = 1.0_f64;
        for timestamps in self.syn_pulses.values() {
            if timestamps.len() < 4 {
                continue;
            }
            let mut iats = Vec::with_capacity(timestamps.len() - 1);
            for w in timestamps.iter().zip(timestamps.iter().skip(1)) {
                let dt_sec = w.1.saturating_sub(*w.0) as f64 / 1e9;
                if dt_sec >= 0.5 {
                    iats.push(dt_sec);
                }
            }
            if iats.len() < 3 {
                continue;
            }
            let mean = iats.iter().sum::<f64>() / iats.len() as f64;
            if mean <= 0.01 {
                continue;
            }
            let var = iats.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / iats.len() as f64;
            let cv = var.sqrt() / mean;
            if cv < best_cv {
                best_cv = cv;
            }
        }
        best_cv.clamp(0.0, 5.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iat_cv_detects_periodic_beacon() {
        let mut w = VmWindowState::default();
        // 5-second beacon with slight jitter
        let times_sec = [0.0, 5.05, 9.95, 15.10, 20.00, 24.90];
        for t in times_sec {
            w.push_syn_pulse((t * 1e9) as u64, 0xdeadbeef);
        }
        let cv = w.compute_best_iat_cv_60s();
        assert!(cv < 0.05, "expected low IAT CV for beacon, got {cv}");
    }

    #[test]
    fn iat_cv_defaults_to_one_without_repeat_peer() {
        let mut w = VmWindowState::default();
        w.push_syn_pulse(1_000_000_000, 1);
        w.push_syn_pulse(2_000_000_000, 2);
        assert_eq!(w.compute_best_iat_cv_60s(), 1.0);
    }
}

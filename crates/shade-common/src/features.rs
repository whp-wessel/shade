use serde::{Deserialize, Serialize};

/// Total number of core behavioral features per 10-second telemetry window.
pub const FEATURE_COUNT: usize = 28;

/// Ordered feature names matching spec.md Section 5.2.
pub const FEATURE_NAMES: [&str; FEATURE_COUNT] = [
    // Host-Physics features (indices 0..15)
    "cpu_util_mean_10s",      // 0
    "cpu_util_stddev_10s",    // 1
    "cpu_util_mean_60s",      // 2
    "cpu_sustained_high_sec", // 3
    "kvm_exit_rate",          // 4
    "kvm_hlt_ratio",          // 5
    "kvm_io_exit_ratio",      // 6
    "kvm_ept_violation_rate", // 7
    "pmu_ipc",                // 8  (PMU*)
    "pmu_llc_miss_ratio",     // 9  (PMU*)
    "pmu_branch_miss_ratio",  // 10 (PMU*)
    "disk_write_bps",         // 11
    "disk_read_bps",          // 12
    "disk_write_read_ratio",  // 13
    "rss_growth_rate",        // 14
    // Network features (indices 15..28)
    "net_egress_bps",              // 15
    "net_ingress_bps",             // 16
    "net_egress_ingress_ratio",    // 17
    "net_pps_egress",              // 18
    "net_unique_dst_ips_10s",      // 19
    "net_unique_dst_ports_10s",    // 20
    "net_syn_ack_ratio",           // 21
    "net_rst_ratio",               // 22
    "net_pkt_size_mean_egress",    // 23
    "net_pkt_size_stddev_egress",  // 24
    "net_iat_cv_60s",              // 25
    "net_dns_nxdomain_ratio",      // 26
    "net_long_lived_low_bw_flows", // 27
];

/// Feature indices fed to the Network Head (`model_net.json`).
pub const NET_FEATURE_INDICES: [usize; 13] = [15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];

/// Feature indices fed to the Host-Physics Head with PMU (`model_host_pmu.json`).
pub const HOST_PMU_FEATURE_INDICES: [usize; 15] =
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

/// Feature indices fed to the Host-Physics Head without PMU (`model_host_nopmu.json`).
pub const HOST_NOPMU_FEATURE_INDICES: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14];

/// Complete 28-feature behavioral snapshot computed over a 10s (5s hop) window.
/// Strictly derived from host-side L3/L4 headers, KVM tracepoints, /proc stats, and optional PMU.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FeatureVector {
    // Compute (1-4)
    pub cpu_util_mean_10s: f64,
    pub cpu_util_stddev_10s: f64,
    pub cpu_util_mean_60s: f64,
    pub cpu_sustained_high_sec: f64,
    // KVM (5-8)
    pub kvm_exit_rate: f64,
    pub kvm_hlt_ratio: f64,
    pub kvm_io_exit_ratio: f64,
    pub kvm_ept_violation_rate: f64,
    // PMU (9-11; 0.0 / ignored when pmu_available == false)
    pub pmu_ipc: f64,
    pub pmu_llc_miss_ratio: f64,
    pub pmu_branch_miss_ratio: f64,
    // Storage & Memory (12-15)
    pub disk_write_bps: f64,
    pub disk_read_bps: f64,
    pub disk_write_read_ratio: f64,
    pub rss_growth_rate: f64,
    // Network (16-28)
    pub net_egress_bps: f64,
    pub net_ingress_bps: f64,
    pub net_egress_ingress_ratio: f64,
    pub net_pps_egress: f64,
    pub net_unique_dst_ips_10s: f64,
    pub net_unique_dst_ports_10s: f64,
    pub net_syn_ack_ratio: f64,
    pub net_rst_ratio: f64,
    pub net_pkt_size_mean_egress: f64,
    pub net_pkt_size_stddev_egress: f64,
    pub net_iat_cv_60s: f64,
    pub net_dns_nxdomain_ratio: f64,
    pub net_long_lived_low_bw_flows: f64,
}

impl FeatureVector {
    pub fn to_array(&self) -> [f64; FEATURE_COUNT] {
        [
            sanitize(self.cpu_util_mean_10s),
            sanitize(self.cpu_util_stddev_10s),
            sanitize(self.cpu_util_mean_60s),
            sanitize(self.cpu_sustained_high_sec),
            sanitize(self.kvm_exit_rate),
            sanitize(self.kvm_hlt_ratio),
            sanitize(self.kvm_io_exit_ratio),
            sanitize(self.kvm_ept_violation_rate),
            sanitize(self.pmu_ipc),
            sanitize(self.pmu_llc_miss_ratio),
            sanitize(self.pmu_branch_miss_ratio),
            sanitize(self.disk_write_bps),
            sanitize(self.disk_read_bps),
            sanitize(self.disk_write_read_ratio),
            sanitize(self.rss_growth_rate),
            sanitize(self.net_egress_bps),
            sanitize(self.net_ingress_bps),
            sanitize(self.net_egress_ingress_ratio),
            sanitize(self.net_pps_egress),
            sanitize(self.net_unique_dst_ips_10s),
            sanitize(self.net_unique_dst_ports_10s),
            sanitize(self.net_syn_ack_ratio),
            sanitize(self.net_rst_ratio),
            sanitize(self.net_pkt_size_mean_egress),
            sanitize(self.net_pkt_size_stddev_egress),
            sanitize(self.net_iat_cv_60s),
            sanitize(self.net_dns_nxdomain_ratio),
            sanitize(self.net_long_lived_low_bw_flows),
        ]
    }

    pub fn from_array(v: &[f64; FEATURE_COUNT]) -> Self {
        Self {
            cpu_util_mean_10s: v[0],
            cpu_util_stddev_10s: v[1],
            cpu_util_mean_60s: v[2],
            cpu_sustained_high_sec: v[3],
            kvm_exit_rate: v[4],
            kvm_hlt_ratio: v[5],
            kvm_io_exit_ratio: v[6],
            kvm_ept_violation_rate: v[7],
            pmu_ipc: v[8],
            pmu_llc_miss_ratio: v[9],
            pmu_branch_miss_ratio: v[10],
            disk_write_bps: v[11],
            disk_read_bps: v[12],
            disk_write_read_ratio: v[13],
            rss_growth_rate: v[14],
            net_egress_bps: v[15],
            net_ingress_bps: v[16],
            net_egress_ingress_ratio: v[17],
            net_pps_egress: v[18],
            net_unique_dst_ips_10s: v[19],
            net_unique_dst_ports_10s: v[20],
            net_syn_ack_ratio: v[21],
            net_rst_ratio: v[22],
            net_pkt_size_mean_egress: v[23],
            net_pkt_size_stddev_egress: v[24],
            net_iat_cv_60s: v[25],
            net_dns_nxdomain_ratio: v[26],
            net_long_lived_low_bw_flows: v[27],
        }
    }

    pub fn net_features(&self) -> [f64; 13] {
        let arr = self.to_array();
        let mut out = [0.0; 13];
        for (dst, &idx) in out.iter_mut().zip(NET_FEATURE_INDICES.iter()) {
            *dst = arr[idx];
        }
        out
    }

    pub fn host_pmu_features(&self) -> [f64; 15] {
        let arr = self.to_array();
        let mut out = [0.0; 15];
        for (dst, &idx) in out.iter_mut().zip(HOST_PMU_FEATURE_INDICES.iter()) {
            *dst = arr[idx];
        }
        out
    }

    pub fn host_nopmu_features(&self) -> [f64; 12] {
        let arr = self.to_array();
        let mut out = [0.0; 12];
        for (dst, &idx) in out.iter_mut().zip(HOST_NOPMU_FEATURE_INDICES.iter()) {
            *dst = arr[idx];
        }
        out
    }
}

#[inline]
fn sanitize(x: f64) -> f64 {
    if x.is_finite() { x } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_feature_vector() {
        let mut arr = [0.0; FEATURE_COUNT];
        for (i, slot) in arr.iter_mut().enumerate() {
            *slot = (i as f64) * 1.25;
        }
        let fv = FeatureVector::from_array(&arr);
        assert_eq!(fv.to_array(), arr);
        assert_eq!(fv.net_features().len(), 13);
        assert_eq!(fv.host_pmu_features().len(), 15);
        assert_eq!(fv.host_nopmu_features().len(), 12);
    }

    #[test]
    fn sanitizes_nan_and_inf() {
        let fv = FeatureVector {
            pmu_ipc: f64::NAN,
            net_syn_ack_ratio: f64::INFINITY,
            ..Default::default()
        };
        let arr = fv.to_array();
        assert_eq!(arr[8], 0.0);
        assert_eq!(arr[21], 0.0);
    }
}

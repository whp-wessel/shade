use serde::{Deserialize, Serialize};

/// Total number of core behavioral features per 10-second telemetry window.
pub const FEATURE_COUNT: usize = 28;

/// Clean Pass-2 `v4b` non-redundant behavioral feature vector length (9 Host No-PMU + 4 Host PMU + 18 Net).
pub const V4_FEATURE_COUNT: usize = 31;

/// Ordered `v4b` engineered feature names (exact 1:1 parity with `ml/train.py` & `ml/run_pass2.py`).
pub const V4_FEATURE_NAMES: [&str; V4_FEATURE_COUNT] = [
    // Host No-PMU (0..9)
    "cpu_util_mean_10s",            // 0
    "cpu_util_mean_60s",            // 1
    "cpu_sustained_high_sec",       // 2
    "cpu_cv",                       // 3
    "cpu_burst_ratio",              // 4
    "log_kvm_exit_rate",            // 5
    "kvm_hlt_ratio",                // 6
    "kvm_io_exit_ratio",            // 7
    "log_kvm_ept_rate",             // 8
    // Host PMU-only (9..13)
    "pmu_ipc",                      // 9
    "pmu_llc_miss_ratio",           // 10
    "pmu_branch_miss_ratio",        // 11
    "pmu_llc_per_ipc",              // 12
    // Network (13..31)
    "log_net_egress_bps",           // 13
    "log_net_ingress_bps",          // 14
    "log_net_egress_ingress_ratio", // 15
    "log_net_pps_egress",           // 16
    "log_unique_dst_ips",           // 17
    "log_unique_dst_ports",         // 18
    "log_fanout",                   // 19
    "log_syn_ack_ratio",            // 20
    "net_rst_ratio",                // 21
    "net_pkt_size_mean_egress",     // 22
    "pkt_size_cv",                  // 23
    "net_iat_cv_60s",               // 24
    "net_dns_nxdomain_ratio",       // 25
    "log_long_lived_flows",         // 26
    "log_asym",                     // 27
    "exfil_asym_sat",               // 28
    "scan_score",                   // 29
    "beacon_active_score",          // 30
];

/// Primary raw feature index (0..28) corresponding to each `v4b` feature (for UI explainability).
pub const V4_TO_RAW_INDEX: [usize; V4_FEATURE_COUNT] = [
    0, 2, 3, 1, 0, 4, 5, 6, 7, // Host No-PMU
    8, 9, 10, 9,               // Host PMU
    15, 16, 17, 18, 19, 20, 20, 21, 22, 23, 24, 25, 26, 27, 17, 17, 21, 25, // Network
];

/// Indices inside `v4b` that are strictly No-PMU-safe (27 features used by `IsolationForest`).
pub const V4_ISO_NOPMU_INDICES: [usize; 27] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30,
];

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

    /// Compute the clean, zero-redundancy 31-feature `v4b` vector with exact Python parity.
    /// Zeroes PMU slots (`9..13`) when `pmu_available == false`.
    pub fn to_v4_array(&self, pmu_available: bool) -> [f64; V4_FEATURE_COUNT] {
        let x = self.to_array();
        let cpu10 = x[0].clamp(0.0, 2.0);
        let cpu_sd = x[1].max(0.0);
        let cpu60 = x[2].clamp(0.0, 2.0);
        let cpu_sust = x[3].max(0.0);
        let kvm_rate = x[4].max(0.0);
        let hlt = x[5].clamp(0.0, 1.0);
        let io_ex = x[6].clamp(0.0, 1.0);
        let ept = x[7].max(0.0);

        let (ipc, llc, br, llc_per_ipc) = if pmu_available {
            let ipc = x[8].max(0.0);
            let llc = x[9].clamp(0.0, 1.0);
            let br = x[10].clamp(0.0, 1.0);
            (ipc, llc, br, llc / (ipc + 0.1))
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };

        let eg_bps = x[15].max(0.0);
        let in_bps = x[16].max(0.0);
        let eg_in = x[17].max(0.0);
        let pps = x[18].max(0.0);
        let u_ips = x[19].max(0.0);
        let u_ports = x[20].max(0.0);
        let syn_ack = x[21].max(0.0);
        let rst = x[22].clamp(0.0, 1.0);
        let pkt_m = x[23].clamp(0.0, 1500.0);
        let pkt_sd = x[24].max(0.0);
        let iat_cv = x[25].clamp(0.0, 5.0);
        let dns_nx = x[26].clamp(0.0, 1.0);
        let ll_flows = x[27].max(0.0);

        let log_eg = eg_bps.ln_1p();
        let log_in = in_bps.ln_1p();
        let log_eg_in = eg_in.ln_1p();
        let log_syn = syn_ack.ln_1p();

        [
            // Host No-PMU (0..9)
            cpu10,
            cpu60,
            cpu_sust,
            cpu_sd / (cpu10 + 0.02),
            cpu10 / (cpu60 + 0.02),
            kvm_rate.ln_1p(),
            hlt,
            io_ex,
            ept.ln_1p(),
            // Host PMU (9..13)
            ipc,
            llc,
            br,
            llc_per_ipc,
            // Network (13..31)
            log_eg,
            log_in,
            log_eg_in,
            pps.ln_1p(),
            u_ips.ln_1p(),
            u_ports.ln_1p(),
            (u_ips * u_ports).ln_1p(),
            log_syn,
            rst,
            pkt_m,
            pkt_sd / (pkt_m + 1.0),
            iat_cv,
            dns_nx,
            ll_flows.ln_1p(),
            (eg_bps / 50.0).ln_1p() - (in_bps / 50.0).ln_1p(),
            log_eg_in * (pkt_m / 1500.0).clamp(0.0, 1.0) * (log_eg / 10.0).clamp(0.0, 1.0),
            log_syn * (u_ips + u_ports).ln_1p(),
            (1.0 - iat_cv.min(1.0)).max(0.0) * log_eg_in.min(2.0),
        ]
    }

    /// Clean `v4c` 31-feature vector: identical to `v4b` except feature 30 (`beacon_active_score`)
    /// is gated strictly on active outbound traffic (`eg_bps >= 15.0 && pps >= 0.15`), and
    /// `net_iat_cv_60s` defaults to `1.0` during completely silent 10s windows (`eg_bps < 10.0 && syn_ack == 0.0`)
    /// so retained 90s IAT history never triggers false positives on quiet `benign-idle` gaps.
    pub fn to_v4c_array(&self, pmu_available: bool) -> [f64; V4_FEATURE_COUNT] {
        let mut out = self.to_v4_array(pmu_available);
        let eg_bps = sanitize(self.net_egress_bps).max(0.0);
        let pps = sanitize(self.net_pps_egress).max(0.0);
        let syn_ack = sanitize(self.net_syn_ack_ratio).max(0.0);
        let active_outbound = (eg_bps >= 15.0 && pps >= 0.15) || syn_ack > 0.0;
        if !active_outbound {
            out[24] = 1.0; // net_iat_cv_60s: silent window has no active beacon pulse
            out[30] = 0.0; // beacon_active_score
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

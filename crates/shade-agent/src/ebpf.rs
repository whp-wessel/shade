use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, PerCpuHashMap, PerCpuValues, RingBuf};
use aya::programs::tc::{SchedClassifier, SchedClassifierLinkId, TcAttach, TcAttachType};
use aya::programs::{LinkOrder, TracePoint};
use aya::util::nr_cpus;
use aya::{Ebpf, Pod};

use crate::window::EbpfTickSample;

pub const SHADOW_NAT_PIN_DIR: &str = "/sys/fs/bpf/shade";
pub const SHADOW_NAT_PIN_PATH: &str = "/sys/fs/bpf/shade/SHADOW_NAT";

#[cfg(has_embedded_ebpf)]
const EMBEDDED_EBPF_BYTES: &[u8] = include_bytes!("../../shade-ebpf/target/shade_ebpf.o");

#[derive(Debug, Clone)]
pub struct TransparentSinkholeConfig {
    pub sinkhole_ipv4: Ipv4Addr,
    pub sinkhole_dns_port: u16,
    pub sinkhole_tcp_port: u16,
    pub veth_host_name: String, // e.g. "shade-sk0"
    pub veth_peer_name: String, // e.g. "shade-sk1"
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ShadeCfg {
    ip_hash_salt: u64,
    sinkhole_ipv4: u32,
    sinkhole_veth_ifindex: u32,
    sinkhole_dns_port: u16,
    sinkhole_tcp_port: u16,
    sinkhole_peer_mac: [u8; 6],
    sinkhole_host_mac: [u8; 6],
    enable_shadow_dnat: u32,
    pad: u32,
}
unsafe impl Pod for ShadeCfg {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct IfaceStatsRaw {
    egress_bytes: u64,
    egress_pkts: u64,
    ingress_bytes: u64,
    ingress_pkts: u64,
    egress_pkt_size_sum: u64,
    egress_pkt_size_sq_sum: u64,
    tcp_syn: u64,
    tcp_ack: u64,
    tcp_rst: u64,
    dns_queries: u64,
    dns_nxdomain: u64,
    headers_observed: u64,
}
unsafe impl Pod for IfaceStatsRaw {}

impl IfaceStatsRaw {
    fn sum_per_cpu(vals: &PerCpuValues<IfaceStatsRaw>) -> Self {
        let mut acc = Self::default();
        for v in vals.iter() {
            acc.egress_bytes = acc.egress_bytes.wrapping_add(v.egress_bytes);
            acc.egress_pkts = acc.egress_pkts.wrapping_add(v.egress_pkts);
            acc.ingress_bytes = acc.ingress_bytes.wrapping_add(v.ingress_bytes);
            acc.ingress_pkts = acc.ingress_pkts.wrapping_add(v.ingress_pkts);
            acc.egress_pkt_size_sum = acc.egress_pkt_size_sum.wrapping_add(v.egress_pkt_size_sum);
            acc.egress_pkt_size_sq_sum = acc
                .egress_pkt_size_sq_sum
                .wrapping_add(v.egress_pkt_size_sq_sum);
            acc.tcp_syn = acc.tcp_syn.wrapping_add(v.tcp_syn);
            acc.tcp_ack = acc.tcp_ack.wrapping_add(v.tcp_ack);
            acc.tcp_rst = acc.tcp_rst.wrapping_add(v.tcp_rst);
            acc.dns_queries = acc.dns_queries.wrapping_add(v.dns_queries);
            acc.dns_nxdomain = acc.dns_nxdomain.wrapping_add(v.dns_nxdomain);
            acc.headers_observed = acc.headers_observed.wrapping_add(v.headers_observed);
        }
        acc
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct IfaceRlStateRaw {
    sec_bucket: u64,
    flow_count: u32,
    syn_count: u32,
}
unsafe impl Pod for IfaceRlStateRaw {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KvmStatsRaw {
    pub total_exits: u64,
    pub hlt_exits: u64,
    pub io_mmio_exits: u64,
    pub ept_npf_exits: u64,
}
unsafe impl Pod for KvmStatsRaw {}

impl KvmStatsRaw {
    fn sum_per_cpu(vals: &PerCpuValues<KvmStatsRaw>) -> Self {
        let mut acc = Self::default();
        for v in vals.iter() {
            acc.total_exits = acc.total_exits.wrapping_add(v.total_exits);
            acc.hlt_exits = acc.hlt_exits.wrapping_add(v.hlt_exits);
            acc.io_mmio_exits = acc.io_mmio_exits.wrapping_add(v.io_mmio_exits);
            acc.ept_npf_exits = acc.ept_npf_exits.wrapping_add(v.ept_npf_exits);
        }
        acc
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowSampleRaw {
    pub ts_ns: u64,
    pub dst_ip_hash: u64,
    pub ifindex: u32,
    pub pkt_len: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ShadowAttemptRaw {
    pub ts_ns: u64,
    pub dst_ip_hash: u64,
    pub ifindex: u32,
    pub dst_port: u16,
    pub pkt_len: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub dns_rcode: u8,
    pub is_dns: u8,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SynPulseRaw {
    ts_ns: u64,
    dst_ip_hash: u64,
    ifindex: u32,
    dst_port: u16,
    pad: u16,
}

pub struct DrainOutput {
    pub per_iface: HashMap<u32, EbpfTickSample>,
    pub flow_samples: Vec<FlowSampleRaw>,
    pub per_pid_kvm: HashMap<u32, KvmStatsRaw>,
    pub syn_pulses: Vec<(u32, u64, u64)>, // (ifindex, ts_ns, dst_ip_hash)
    pub shadow_attempts: Vec<ShadowAttemptRaw>,
    pub total_headers_delta: u64,
    pub total_kvm_exits_delta: u64,
}

/// How a TAP is hooked. A shadow TAP carries the only IPv4 source its clone may send from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TapRole {
    Production,
    Shadow(Ipv4Addr),
}

struct AttachedTap {
    ingress_link: SchedClassifierLinkId,
    egress_link: SchedClassifierLinkId,
    role: TapRole,
    uses_shadow_dnat: bool,
}

pub struct EbpfCollector {
    bpf: Ebpf,
    attached_taps: HashMap<u32, AttachedTap>,
    transparent_dnat_active: bool,
    tracked_pids: HashSet<u32>,
    prev_iface: HashMap<u32, IfaceStatsRaw>,
    prev_kvm: HashMap<u32, KvmStatsRaw>,
    n_cpus: usize,
}

impl EbpfCollector {
    pub fn load(
        obj_path: Option<&Path>,
        sinkhole_cfg: Option<&TransparentSinkholeConfig>,
    ) -> Result<Self> {
        let mut bpf = load_ebpf_object(obj_path)?;
        let n_cpus = nr_cpus()
            .map_err(|(_, e)| anyhow::anyhow!("nr_cpus: {e}"))?
            .get() as usize;

        let salt = generate_boot_salt();
        let mut cfg = ShadeCfg {
            ip_hash_salt: salt,
            ..Default::default()
        };

        // Load production passive TCX programs (100% read-only TCX_NEXT)
        {
            let prog_in: &mut SchedClassifier = bpf
                .program_mut("shade_tc_ingress")
                .context("missing shade_tc_ingress program")?
                .try_into()?;
            prog_in.load()?;
        }
        {
            let prog_eg: &mut SchedClassifier = bpf
                .program_mut("shade_tc_egress")
                .context("missing shade_tc_egress program")?
                .try_into()?;
            prog_eg.load()?;
        }

        // Optionally load shadow-only transparent sinkhole DNAT programs
        let mut transparent_dnat_active = false;
        if let Some(scfg) = sinkhole_cfg {
            match setup_transparent_sinkhole_veth(scfg) {
                Ok((host_ifindex, host_mac, peer_mac)) => {
                    cfg.sinkhole_ipv4 = u32::from_ne_bytes(scfg.sinkhole_ipv4.octets());
                    cfg.sinkhole_veth_ifindex = host_ifindex;
                    cfg.sinkhole_dns_port = scfg.sinkhole_dns_port;
                    cfg.sinkhole_tcp_port = scfg.sinkhole_tcp_port;
                    cfg.sinkhole_host_mac = host_mac;
                    cfg.sinkhole_peer_mac = peer_mac;
                    cfg.enable_shadow_dnat = 1;

                    let prog_dnat: &mut SchedClassifier = bpf
                        .program_mut("shade_shadow_dnat_ingress")
                        .context("missing shade_shadow_dnat_ingress")?
                        .try_into()?;
                    prog_dnat.load()?;

                    let prog_ret: &mut SchedClassifier = bpf
                        .program_mut("shade_shadow_dnat_egress")
                        .context("missing shade_shadow_dnat_egress")?
                        .try_into()?;
                    prog_ret.load()?;
                    transparent_dnat_active = true;

                    // Pin SHADOW_NAT so shade-sinkhole can look up exact original dst_port & dst_ip_hash
                    let _ = std::fs::create_dir_all(SHADOW_NAT_PIN_DIR);
                    let _ = std::fs::remove_file(SHADOW_NAT_PIN_PATH);
                    if let Some(map) = bpf.map("SHADOW_NAT")
                        && let Err(err) = map.pin(SHADOW_NAT_PIN_PATH)
                    {
                        tracing::warn!(error = %err, "failed to pin SHADOW_NAT map");
                    }
                    tracing::info!(
                        sinkhole_ip = %scfg.sinkhole_ipv4,
                        dns_port = scfg.sinkhole_dns_port,
                        tcp_port = scfg.sinkhole_tcp_port,
                        veth = %scfg.veth_host_name,
                        veth_ifindex = host_ifindex,
                        "transparent shadow-only eBPF sinkhole DNAT active (production VMs remain 100% passive)"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "transparent shadow sinkhole veth setup failed; falling back to passive pre-egress observation"
                    );
                }
            }
        }

        if let Some(map) = bpf.map_mut("SHADE_CFG") {
            let mut cfg_map: Array<&mut MapData, ShadeCfg> = Array::try_from(map)?;
            cfg_map.set(0, &cfg, 0)?;
        }

        // Load & attach lock-free PERCPU KVM exit + MMIO/PIO tracepoints
        {
            let tp: &mut TracePoint = bpf
                .program_mut("shade_kvm_exit")
                .context("missing shade_kvm_exit program")?
                .try_into()?;
            tp.load()?;
            tp.attach("kvm", "kvm_exit")
                .context("failed to attach tracepoint kvm:kvm_exit")?;
        }
        for (prog_name, tp_name) in [
            ("shade_kvm_mmio", "kvm_mmio"),
            ("shade_kvm_pio", "kvm_pio"),
            ("shade_kvm_fast_mmio", "kvm_fast_mmio"),
        ] {
            if let Some(prog) = bpf.program_mut(prog_name)
                && let Ok(tp) = <&mut TracePoint>::try_from(prog)
                && tp.load().is_ok()
                && let Err(err) = tp.attach("kvm", tp_name)
            {
                tracing::debug!(error = %err, tp = tp_name, "optional kvm tracepoint unavailable");
            }
        }

        tracing::info!(
            cpus = n_cpus,
            transparent_dnat = transparent_dnat_active,
            "loaded shade-ebpf (PERCPU_HASH + rate-limited FLOW_SAMPLES + TCX Order::First)"
        );
        Ok(Self {
            bpf,
            attached_taps: HashMap::new(),
            transparent_dnat_active,
            tracked_pids: HashSet::new(),
            prev_iface: HashMap::new(),
            prev_kvm: HashMap::new(),
            n_cpus,
        })
    }

    /// Reconcile attached TCX links and tracked VMM TGIDs with active Virtax VMs.
    pub fn sync_targets(&mut self, active_ifaces: &[(u32, TapRole)], active_pids: &[u32]) {
        let active_iface_map: HashMap<u32, TapRole> = active_ifaces.iter().copied().collect();

        // 1. Detach vanished TAPs (or TAPs whose role changed)
        let stale_ifaces: Vec<u32> = self
            .attached_taps
            .iter()
            .filter_map(|(&idx, att)| {
                let Some(&role) = active_iface_map.get(&idx) else {
                    return Some(idx);
                };
                if att.role != role { Some(idx) } else { None }
            })
            .collect();

        for idx in stale_ifaces {
            if let Some(att) = self.attached_taps.remove(&idx) {
                let in_prog = if att.uses_shadow_dnat {
                    "shade_shadow_dnat_ingress"
                } else {
                    "shade_tc_ingress"
                };
                if let Some(prog) = self.bpf.program_mut(in_prog)
                    && let Ok(sc) = <&mut SchedClassifier>::try_from(prog)
                {
                    let _ = sc.detach(att.ingress_link);
                }
                let eg_prog = if att.uses_shadow_dnat {
                    "shade_shadow_dnat_egress"
                } else {
                    "shade_tc_egress"
                };
                if let Some(prog) = self.bpf.program_mut(eg_prog)
                    && let Ok(sc) = <&mut SchedClassifier>::try_from(prog)
                {
                    let _ = sc.detach(att.egress_link);
                }
            }
            if let Some(map) = self.bpf.map_mut("SHADOW_IFACES")
                && let Ok(mut m) = BpfHashMap::<_, u32, u32>::try_from(map)
            {
                let _ = m.remove(&idx);
            }
            if let Some(map) = self.bpf.map_mut("IFACE_STATS")
                && let Ok(mut m) = PerCpuHashMap::<_, u32, IfaceStatsRaw>::try_from(map)
            {
                let _ = m.remove(&idx);
            }
            if let Some(map) = self.bpf.map_mut("IFACE_RL")
                && let Ok(mut m) = PerCpuHashMap::<_, u32, IfaceRlStateRaw>::try_from(map)
            {
                let _ = m.remove(&idx);
            }
            self.prev_iface.remove(&idx);
        }

        // 2. Attach new TAPs at TCX Order::First
        for (&idx, &role) in &active_iface_map {
            if self.attached_taps.contains_key(&idx) {
                continue;
            }
            self.set_shadow_ip(idx, role);

            let is_shadow = role != TapRole::Production;
            let uses_shadow_dnat = is_shadow && self.transparent_dnat_active;
            let in_prog_name = if uses_shadow_dnat {
                "shade_shadow_dnat_ingress"
            } else {
                "shade_tc_ingress"
            };
            let eg_prog_name = if uses_shadow_dnat {
                "shade_shadow_dnat_egress"
            } else {
                "shade_tc_egress"
            };

            let ingress_res = self
                .bpf
                .program_mut(in_prog_name)
                .and_then(|p| <&mut SchedClassifier>::try_from(p).ok())
                .map(|sc| {
                    sc.attach(
                        idx,
                        TcAttach::Tcx {
                            attach_type: TcAttachType::Ingress,
                            order: LinkOrder::first(),
                        },
                    )
                });

            let egress_res = self
                .bpf
                .program_mut(eg_prog_name)
                .and_then(|p| <&mut SchedClassifier>::try_from(p).ok())
                .map(|sc| {
                    sc.attach(
                        idx,
                        TcAttach::Tcx {
                            attach_type: TcAttachType::Egress,
                            order: LinkOrder::first(),
                        },
                    )
                });

            match (ingress_res, egress_res) {
                (Some(Ok(ingress_link)), Some(Ok(egress_link))) => {
                    self.attached_taps.insert(
                        idx,
                        AttachedTap {
                            ingress_link,
                            egress_link,
                            role,
                            uses_shadow_dnat,
                        },
                    );
                    tracing::info!(
                        ifindex = idx,
                        is_shadow,
                        uses_shadow_dnat,
                        "attached TCX Order::First hooks to Virtax TAP"
                    );
                }
                (in_r, eg_r) => {
                    // Clean up any half-attached link so retries never stack duplicate TCX hooks
                    let in_err = match in_r {
                        Some(Ok(link)) => {
                            if let Some(prog) = self.bpf.program_mut(in_prog_name)
                                && let Ok(sc) = <&mut SchedClassifier>::try_from(prog)
                            {
                                let _ = sc.detach(link);
                            }
                            None
                        }
                        other => Some(format!("{other:?}")),
                    };
                    let eg_err = match eg_r {
                        Some(Ok(link)) => {
                            if let Some(prog) = self.bpf.program_mut(eg_prog_name)
                                && let Ok(sc) = <&mut SchedClassifier>::try_from(prog)
                            {
                                let _ = sc.detach(link);
                            }
                            None
                        }
                        other => Some(format!("{other:?}")),
                    };
                    tracing::warn!(
                        ifindex = idx,
                        ingress = ?in_err,
                        egress = ?eg_err,
                        "failed to attach TCX hooks to TAP (partial link detached; will retry next reconcile)"
                    );
                }
            }
        }

        // 3. Reconcile tracked VMM TGIDs in PERCPU KVM_STATS map
        let active_pid_set: HashSet<u32> = active_pids.iter().copied().collect();
        if let Some(map) = self.bpf.map_mut("KVM_STATS")
            && let Ok(mut kvm_map) = PerCpuHashMap::<_, u32, KvmStatsRaw>::try_from(map)
        {
            let stale_pids: Vec<u32> = self
                .tracked_pids
                .iter()
                .copied()
                .filter(|p| !active_pid_set.contains(p))
                .collect();
            for pid in stale_pids {
                let _ = kvm_map.remove(&pid);
                self.tracked_pids.remove(&pid);
                self.prev_kvm.remove(&pid);
            }
            for &pid in active_pids {
                if !self.tracked_pids.contains(&pid)
                    && let Ok(z) = PerCpuValues::try_from(vec![KvmStatsRaw::default(); self.n_cpus])
                    && kvm_map.insert(&pid, z, 0).is_ok()
                {
                    self.tracked_pids.insert(pid);
                }
            }
        }
    }

    fn set_shadow_ip(&mut self, ifindex: u32, role: TapRole) {
        if let Some(map) = self.bpf.map_mut("SHADOW_IFACES")
            && let Ok(mut m) = BpfHashMap::<_, u32, u32>::try_from(map)
        {
            match role {
                TapRole::Shadow(ip) => {
                    let _ = m.insert(&ifindex, &u32::from_ne_bytes(ip.octets()), 0);
                }
                TapRole::Production => {
                    let _ = m.remove(&ifindex);
                }
            }
        }
    }

    /// Drain 1-second deltas from PERCPU IFACE_STATS, PERCPU KVM_STATS, FLOW_SAMPLES,
    /// SYN_PULSES, and SHADOW_EVENTS (zero global 65k BPF table scans!).
    pub fn drain_1s(&mut self) -> DrainOutput {
        let mut per_iface: HashMap<u32, EbpfTickSample> = HashMap::new();
        let mut flow_samples = Vec::new();
        let mut per_pid_kvm: HashMap<u32, KvmStatsRaw> = HashMap::new();
        let mut syn_pulses = Vec::new();
        let mut shadow_attempts = Vec::new();
        let mut total_headers_delta = 0u64;
        let mut total_kvm_exits_delta = 0u64;

        // 1. Sum PERCPU IFACE_STATS deltas across CPUs
        if let Some(map) = self.bpf.map("IFACE_STATS")
            && let Ok(iface_map) = PerCpuHashMap::<_, u32, IfaceStatsRaw>::try_from(map)
        {
            for (ifindex, cpu_vals) in iface_map.iter().flatten() {
                let cur = IfaceStatsRaw::sum_per_cpu(&cpu_vals);
                let prev = self.prev_iface.insert(ifindex, cur).unwrap_or_default();
                let headers_d = cur.headers_observed.wrapping_sub(prev.headers_observed);
                total_headers_delta = total_headers_delta.saturating_add(headers_d);
                per_iface.insert(
                    ifindex,
                    EbpfTickSample {
                        egress_bytes: cur.egress_bytes.wrapping_sub(prev.egress_bytes),
                        egress_pkts: cur.egress_pkts.wrapping_sub(prev.egress_pkts),
                        ingress_bytes: cur.ingress_bytes.wrapping_sub(prev.ingress_bytes),
                        egress_pkt_size_sum: cur
                            .egress_pkt_size_sum
                            .wrapping_sub(prev.egress_pkt_size_sum),
                        egress_pkt_size_sq_sum: cur
                            .egress_pkt_size_sq_sum
                            .wrapping_sub(prev.egress_pkt_size_sq_sum),
                        tcp_syn: cur.tcp_syn.wrapping_sub(prev.tcp_syn),
                        tcp_ack: cur.tcp_ack.wrapping_sub(prev.tcp_ack),
                        tcp_rst: cur.tcp_rst.wrapping_sub(prev.tcp_rst),
                        dns_queries: cur.dns_queries.wrapping_sub(prev.dns_queries),
                        dns_nxdomain: cur.dns_nxdomain.wrapping_sub(prev.dns_nxdomain),
                        ..Default::default()
                    },
                );
            }
        }

        // 2. Drain rate-limited FLOW_SAMPLES ringbuf (bounded per tick, zero cross-tenant eviction)
        if let Some(map) = self.bpf.map_mut("FLOW_SAMPLES")
            && let Ok(mut rb) = RingBuf::try_from(map)
        {
            for _ in 0..8192 {
                let Some(item) = rb.next() else {
                    break;
                };
                if item.len() >= std::mem::size_of::<FlowSampleRaw>() {
                    let ev =
                        unsafe { std::ptr::read_unaligned(item.as_ptr() as *const FlowSampleRaw) };
                    flow_samples.push(ev);
                }
            }
        }

        // 3. Sum PERCPU KVM_STATS deltas across CPUs
        if let Some(map) = self.bpf.map("KVM_STATS")
            && let Ok(kvm_map) = PerCpuHashMap::<_, u32, KvmStatsRaw>::try_from(map)
        {
            for (pid, cpu_vals) in kvm_map.iter().flatten() {
                let cur = KvmStatsRaw::sum_per_cpu(&cpu_vals);
                let prev = self.prev_kvm.insert(pid, cur).unwrap_or_default();
                let tot = cur.total_exits.wrapping_sub(prev.total_exits);
                total_kvm_exits_delta = total_kvm_exits_delta.saturating_add(tot);
                per_pid_kvm.insert(
                    pid,
                    KvmStatsRaw {
                        total_exits: tot,
                        hlt_exits: cur.hlt_exits.wrapping_sub(prev.hlt_exits),
                        io_mmio_exits: cur.io_mmio_exits.wrapping_sub(prev.io_mmio_exits),
                        ept_npf_exits: cur.ept_npf_exits.wrapping_sub(prev.ept_npf_exits),
                    },
                );
            }
        }

        // 4. Drain SYN_PULSES ringbuf
        if let Some(map) = self.bpf.map_mut("SYN_PULSES")
            && let Ok(mut rb) = RingBuf::try_from(map)
        {
            for _ in 0..4096 {
                let Some(item) = rb.next() else {
                    break;
                };
                if item.len() >= std::mem::size_of::<SynPulseRaw>() {
                    let ev =
                        unsafe { std::ptr::read_unaligned(item.as_ptr() as *const SynPulseRaw) };
                    syn_pulses.push((ev.ifindex, ev.ts_ns, ev.dst_ip_hash));
                }
            }
        }

        // 5. Drain SHADOW_EVENTS ringbuf
        if let Some(map) = self.bpf.map_mut("SHADOW_EVENTS")
            && let Ok(mut rb) = RingBuf::try_from(map)
        {
            for _ in 0..4096 {
                let Some(item) = rb.next() else {
                    break;
                };
                if item.len() >= std::mem::size_of::<ShadowAttemptRaw>() {
                    let ev = unsafe {
                        std::ptr::read_unaligned(item.as_ptr() as *const ShadowAttemptRaw)
                    };
                    shadow_attempts.push(ev);
                }
            }
        }

        DrainOutput {
            per_iface,
            flow_samples,
            per_pid_kvm,
            syn_pulses,
            shadow_attempts,
            total_headers_delta,
            total_kvm_exits_delta,
        }
    }
}

fn load_ebpf_object(obj_path: Option<&Path>) -> Result<Ebpf> {
    if let Some(p) = obj_path
        && p.exists()
    {
        tracing::info!(path = %p.display(), "loading shade-ebpf ELF from disk");
        return Ebpf::load_file(p)
            .with_context(|| format!("failed to load eBPF ELF at {}", p.display()));
    }

    #[cfg(has_embedded_ebpf)]
    {
        tracing::info!(
            bytes = EMBEDDED_EBPF_BYTES.len(),
            "loading embedded single-binary shade-ebpf ELF"
        );
        Ebpf::load(EMBEDDED_EBPF_BYTES).context("failed to load embedded shade-ebpf ELF bytes")
    }

    #[cfg(not(has_embedded_ebpf))]
    {
        let fallback = Path::new("/usr/lib/shade/shade_ebpf.o");
        if fallback.exists() {
            tracing::info!(path = %fallback.display(), "loading shade-ebpf ELF from /usr/lib/shade");
            return Ebpf::load_file(fallback)
                .with_context(|| format!("failed to load eBPF ELF at {}", fallback.display()));
        }
        anyhow::bail!("shade_ebpf.o not found (run `just build-ebpf` or pass `--ebpf-obj <path>`)");
    }
}

/// Idempotently creates the isolated host sinkhole veth pair (`shade-sk0` <-> `shade-sk1`)
/// with `arp off` and assigns `<sinkhole_ipv4>/32` on `shade-sk1`. Return packets from
/// `shade-sinkhole` follow Virtax's per-VM `/32` routes directly to the shadow TAP, where
/// `shade_shadow_dnat_egress` performs reverse-NAT before guest delivery.
fn setup_transparent_sinkhole_veth(
    cfg: &TransparentSinkholeConfig,
) -> Result<(u32, [u8; 6], [u8; 6])> {
    let host_dev = &cfg.veth_host_name;
    let peer_dev = &cfg.veth_peer_name;
    let ip_cidr = format!("{}/32", cfg.sinkhole_ipv4);

    if !Path::new(&format!("/sys/class/net/{host_dev}")).exists()
        && let Err(err) = run_ip(&[
            "link", "add", host_dev, "type", "veth", "peer", "name", peer_dev,
        ])
        && !Path::new(&format!("/sys/class/net/{host_dev}")).exists()
    {
        // Only fail if the interface still doesn't exist (handles concurrent startup race with shade-sinkhole)
        return Err(err);
    }
    run_ip(&["link", "set", host_dev, "arp", "off", "up"])?;
    run_ip(&["link", "set", peer_dev, "arp", "off", "up"])?;
    // Ignore error if address already assigned
    let _ = run_ip(&["addr", "replace", &ip_cidr, "dev", peer_dev]);

    let host_ifindex: u32 = std::fs::read_to_string(format!("/sys/class/net/{host_dev}/ifindex"))
        .context("read host veth ifindex")?
        .trim()
        .parse()?;
    let host_mac = read_mac(&format!("/sys/class/net/{host_dev}/address"))?;
    let peer_mac = read_mac(&format!("/sys/class/net/{peer_dev}/address"))?;
    Ok((host_ifindex, host_mac, peer_mac))
}

fn run_ip(args: &[&str]) -> Result<()> {
    let mut child = std::process::Command::new("ip")
        .args(args)
        .spawn()
        .with_context(|| format!("failed to spawn `ip {}`", args.join(" ")))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                anyhow::bail!("`ip {}` exited with {status}", args.join(" "));
            }
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("`ip {}` timed out after 5s", args.join(" "));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn read_mac(path: &str) -> Result<[u8; 6]> {
    let raw = std::fs::read_to_string(path)?;
    let parts: Vec<u8> = raw
        .trim()
        .split(':')
        .map(|h| u8::from_str_radix(h, 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if parts.len() != 6 {
        anyhow::bail!("invalid MAC at {path}: {raw}");
    }
    Ok([parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]])
}

fn generate_boot_salt() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    }
    let val = u64::from_ne_bytes(buf);
    if val == 0 { 0x517cc1b727220a95 } else { val }
}

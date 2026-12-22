use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::tc::{SchedClassifier, SchedClassifierLinkId, TcAttach, TcAttachType};
use aya::programs::{LinkOrder, TracePoint};
use aya::{Ebpf, Pod};

use crate::window::EbpfTickSample;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ShadeCfg {
    ip_hash_salt: u64,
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

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct FlowKeyRaw {
    ifindex: u32,
    dst_port: u16,
    proto: u8,
    pad: u8,
    dst_ip_hash: u64,
}
unsafe impl Pod for FlowKeyRaw {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct FlowValRaw {
    first_seen_ns: u64,
    last_seen_ns: u64,
    bytes: u64,
    pkts: u64,
    syn_count: u32,
    rst_count: u32,
}
unsafe impl Pod for FlowValRaw {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KvmStatsRaw {
    pub total_exits: u64,
    pub hlt_exits: u64,
    pub io_mmio_exits: u64,
    pub ept_npf_exits: u64,
}
unsafe impl Pod for KvmStatsRaw {}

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
    pub per_iface_peers: HashMap<u32, (HashSet<u64>, HashSet<u16>)>,
    pub per_pid_kvm: HashMap<u32, KvmStatsRaw>,
    pub syn_pulses: Vec<(u32, u64, u64)>, // (ifindex, ts_ns, dst_ip_hash)
    pub shadow_attempts: Vec<ShadowAttemptRaw>,
    pub total_headers_delta: u64,
    pub total_kvm_exits_delta: u64,
}

struct AttachedTap {
    ingress_link: SchedClassifierLinkId,
    egress_link: SchedClassifierLinkId,
    is_shadow: bool,
}

pub struct EbpfCollector {
    bpf: Ebpf,
    attached_taps: HashMap<u32, AttachedTap>,
    tracked_pids: HashSet<u32>,
    prev_iface: HashMap<u32, IfaceStatsRaw>,
    prev_kvm: HashMap<u32, KvmStatsRaw>,
}

impl EbpfCollector {
    pub fn load(obj_path: &Path) -> Result<Self> {
        let mut bpf = Ebpf::load_file(obj_path)
            .with_context(|| format!("failed to load eBPF ELF at {}", obj_path.display()))?;

        // Initialize per-boot random salt for dst_ip hashing inside eBPF
        let salt = generate_boot_salt();
        if let Some(map) = bpf.map_mut("SHADE_CFG") {
            let mut cfg_map: Array<&mut MapData, ShadeCfg> = Array::try_from(map)?;
            cfg_map.set(0, &ShadeCfg { ip_hash_salt: salt }, 0)?;
        }

        // Load TCX ingress & egress classifier programs (attached dynamically per VM TAP)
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

        // Load and attach KVM exit + MMIO/PIO tracepoints (filtered in-kernel by KVM_STATS keys)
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

        tracing::info!("loaded shade-ebpf (TCX Order::First + kvm_exit/kvm_mmio/kvm_pio)");
        Ok(Self {
            bpf,
            attached_taps: HashMap::new(),
            tracked_pids: HashSet::new(),
            prev_iface: HashMap::new(),
            prev_kvm: HashMap::new(),
        })
    }

    /// Reconcile attached TCX links and tracked VMM TGIDs with active Virtax VMs.
    pub fn sync_targets(&mut self, active_ifaces: &[(u32, bool)], active_pids: &[u32]) {
        let active_iface_map: HashMap<u32, bool> = active_ifaces.iter().copied().collect();

        // 1. Detach vanished TAPs
        let stale_ifaces: Vec<u32> = self
            .attached_taps
            .keys()
            .copied()
            .filter(|idx| !active_iface_map.contains_key(idx))
            .collect();
        for idx in stale_ifaces {
            if let Some(att) = self.attached_taps.remove(&idx) {
                if let Some(prog) = self.bpf.program_mut("shade_tc_ingress")
                    && let Ok(sc) = <&mut SchedClassifier>::try_from(prog)
                {
                    let _ = sc.detach(att.ingress_link);
                }
                if let Some(prog) = self.bpf.program_mut("shade_tc_egress")
                    && let Ok(sc) = <&mut SchedClassifier>::try_from(prog)
                {
                    let _ = sc.detach(att.egress_link);
                }
            }
            if let Some(map) = self.bpf.map_mut("SHADOW_IFACES")
                && let Ok(mut m) = BpfHashMap::<_, u32, u8>::try_from(map)
            {
                let _ = m.remove(&idx);
            }
            if let Some(map) = self.bpf.map_mut("IFACE_STATS")
                && let Ok(mut m) = BpfHashMap::<_, u32, IfaceStatsRaw>::try_from(map)
            {
                let _ = m.remove(&idx);
            }
            self.prev_iface.remove(&idx);
        }

        // 2. Attach new TAPs at TCX Order::First (runs BEFORE Virtax's Order::Last program!)
        for (&idx, &is_shadow) in &active_iface_map {
            if let Some(existing) = self.attached_taps.get_mut(&idx) {
                if existing.is_shadow != is_shadow {
                    existing.is_shadow = is_shadow;
                    self.set_shadow_flag(idx, is_shadow);
                }
                continue;
            }

            let ingress_res = self
                .bpf
                .program_mut("shade_tc_ingress")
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
                .program_mut("shade_tc_egress")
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
                            is_shadow,
                        },
                    );
                    self.set_shadow_flag(idx, is_shadow);
                    tracing::info!(
                        ifindex = idx,
                        is_shadow,
                        "attached passive TCX Order::First hooks to Virtax TAP"
                    );
                }
                (in_r, eg_r) => {
                    tracing::warn!(
                        ifindex = idx,
                        ingress = ?in_r,
                        egress = ?eg_r,
                        "failed to attach TCX hooks to TAP (will retry next reconcile)"
                    );
                }
            }
        }

        // 3. Reconcile tracked VMM TGIDs in KVM_STATS map
        let active_pid_set: HashSet<u32> = active_pids.iter().copied().collect();
        if let Some(map) = self.bpf.map_mut("KVM_STATS")
            && let Ok(mut kvm_map) = BpfHashMap::<_, u32, KvmStatsRaw>::try_from(map)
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
                    && kvm_map.insert(&pid, &KvmStatsRaw::default(), 0).is_ok()
                {
                    self.tracked_pids.insert(pid);
                }
            }
        }
    }

    fn set_shadow_flag(&mut self, ifindex: u32, is_shadow: bool) {
        if let Some(map) = self.bpf.map_mut("SHADOW_IFACES")
            && let Ok(mut m) = BpfHashMap::<_, u32, u8>::try_from(map)
        {
            if is_shadow {
                let _ = m.insert(&ifindex, &1u8, 0);
            } else {
                let _ = m.remove(&ifindex);
            }
        }
    }

    /// Drain 1-second deltas from IFACE_STATS, FLOW_STATS, KVM_STATS, SYN_PULSES, and SHADOW_EVENTS.
    pub fn drain_1s(&mut self) -> DrainOutput {
        let mut per_iface: HashMap<u32, EbpfTickSample> = HashMap::new();
        let mut per_iface_peers: HashMap<u32, (HashSet<u64>, HashSet<u16>)> = HashMap::new();
        let mut per_pid_kvm: HashMap<u32, KvmStatsRaw> = HashMap::new();
        let mut syn_pulses = Vec::new();
        let mut shadow_attempts = Vec::new();
        let mut total_headers_delta = 0u64;
        let mut total_kvm_exits_delta = 0u64;

        // 1. Read IFACE_STATS deltas
        if let Some(map) = self.bpf.map("IFACE_STATS")
            && let Ok(iface_map) = BpfHashMap::<_, u32, IfaceStatsRaw>::try_from(map)
        {
            for (ifindex, cur) in iface_map.iter().flatten() {
                let prev = self.prev_iface.insert(ifindex, cur).unwrap_or_default();
                let headers_d = cur.headers_observed.saturating_sub(prev.headers_observed);
                total_headers_delta = total_headers_delta.saturating_add(headers_d);
                per_iface.insert(
                    ifindex,
                    EbpfTickSample {
                        egress_bytes: cur.egress_bytes.saturating_sub(prev.egress_bytes),
                        egress_pkts: cur.egress_pkts.saturating_sub(prev.egress_pkts),
                        ingress_bytes: cur.ingress_bytes.saturating_sub(prev.ingress_bytes),
                        egress_pkt_size_sum: cur
                            .egress_pkt_size_sum
                            .saturating_sub(prev.egress_pkt_size_sum),
                        egress_pkt_size_sq_sum: cur
                            .egress_pkt_size_sq_sum
                            .saturating_sub(prev.egress_pkt_size_sq_sum),
                        tcp_syn: cur.tcp_syn.saturating_sub(prev.tcp_syn),
                        tcp_ack: cur.tcp_ack.saturating_sub(prev.tcp_ack),
                        tcp_rst: cur.tcp_rst.saturating_sub(prev.tcp_rst),
                        dns_queries: cur.dns_queries.saturating_sub(prev.dns_queries),
                        dns_nxdomain: cur.dns_nxdomain.saturating_sub(prev.dns_nxdomain),
                        ..Default::default()
                    },
                );
            }
        }

        // 2. Inspect FLOW_STATS for 10s unique dst IPs/ports and long-lived low-BW flows
        let now_ns = monotonic_ns();
        let cutoff_10s = now_ns.saturating_sub(10_000_000_000);
        let cutoff_30s = now_ns.saturating_sub(30_000_000_000);
        let mut active_ips_10s: HashMap<u32, HashSet<u64>> = HashMap::new();
        let mut active_ports_10s: HashMap<u32, HashSet<u16>> = HashMap::new();
        let mut long_lived_counts: HashMap<u32, usize> = HashMap::new();

        if let Some(map) = self.bpf.map("FLOW_STATS")
            && let Ok(flow_map) = BpfHashMap::<_, FlowKeyRaw, FlowValRaw>::try_from(map)
        {
            for (fk, fv) in flow_map.iter().flatten() {
                if fv.last_seen_ns >= cutoff_10s {
                    active_ips_10s
                        .entry(fk.ifindex)
                        .or_default()
                        .insert(fk.dst_ip_hash);
                    active_ports_10s
                        .entry(fk.ifindex)
                        .or_default()
                        .insert(fk.dst_port);
                }
                // Long-lived low-bandwidth TCP flow (Stratum pool / reverse shell):
                // active within last 30s, lived >= 18s, avg egress throughput < 4096 B/s, >= 2 pkts
                if fk.proto == 6 && fv.last_seen_ns >= cutoff_30s && fv.pkts >= 2 {
                    let duration_sec =
                        fv.last_seen_ns.saturating_sub(fv.first_seen_ns) as f64 / 1e9;
                    if duration_sec >= 18.0 {
                        let bps = fv.bytes as f64 / duration_sec;
                        if bps < 4096.0 {
                            *long_lived_counts.entry(fk.ifindex).or_default() += 1;
                        }
                    }
                }
            }
        }

        for (ifindex, ips) in active_ips_10s {
            let ports = active_ports_10s.remove(&ifindex).unwrap_or_default();
            let entry = per_iface.entry(ifindex).or_default();
            entry.unique_dst_ips_10s = ips.len();
            entry.unique_dst_ports_10s = ports.len();
            per_iface_peers.insert(ifindex, (ips, ports));
        }
        for (ifindex, cnt) in long_lived_counts {
            per_iface
                .entry(ifindex)
                .or_default()
                .long_lived_low_bw_flows = cnt;
        }

        // 3. Read KVM_STATS deltas
        if let Some(map) = self.bpf.map("KVM_STATS")
            && let Ok(kvm_map) = BpfHashMap::<_, u32, KvmStatsRaw>::try_from(map)
        {
            for (pid, cur) in kvm_map.iter().flatten() {
                let prev = self.prev_kvm.insert(pid, cur).unwrap_or_default();
                let tot = cur.total_exits.saturating_sub(prev.total_exits);
                total_kvm_exits_delta = total_kvm_exits_delta.saturating_add(tot);
                per_pid_kvm.insert(
                    pid,
                    KvmStatsRaw {
                        total_exits: tot,
                        hlt_exits: cur.hlt_exits.saturating_sub(prev.hlt_exits),
                        io_mmio_exits: cur.io_mmio_exits.saturating_sub(prev.io_mmio_exits),
                        ept_npf_exits: cur.ept_npf_exits.saturating_sub(prev.ept_npf_exits),
                    },
                );
            }
        }

        // 4. Drain SYN_PULSES ringbuf (bounded per tick)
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
            per_iface_peers,
            per_pid_kvm,
            syn_pulses,
            shadow_attempts,
            total_headers_delta,
            total_kvm_exits_delta,
        }
    }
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

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

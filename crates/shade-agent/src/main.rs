mod compute;
#[cfg(target_os = "linux")]
mod ebpf;
#[cfg(target_os = "linux")]
mod mapper;
mod pmu;
mod window;

#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use chrono::Utc;
use clap::Parser;
#[cfg(target_os = "linux")]
use shade_common::{
    FEATURE_NAMES, FeatureIngestBatch, SinkholeEvent, SinkholeEventKind, SinkholeEventSource,
    TrackedVm, VmFeatureWindow,
};
#[cfg(target_os = "linux")]
use tracing_subscriber::EnvFilter;

#[cfg(target_os = "linux")]
use crate::compute::{ComputeCollector, read_host_free_ram_ratio};
#[cfg(target_os = "linux")]
use crate::ebpf::{EbpfCollector, TapRole, TransparentSinkholeConfig};
#[cfg(target_os = "linux")]
use crate::mapper::HostMapper;
#[cfg(target_os = "linux")]
use crate::pmu::PmuCollector;
#[cfg(target_os = "linux")]
use crate::window::{EbpfTickSample, VmWindowState};

#[derive(Parser, Debug)]
#[command(
    name = "shade-agent",
    about = "Zero-inspection eBPF/KVM/PMU telemetry collector for Virtax worker nodes"
)]
struct Args {
    /// Controller base URL (e.g. http://127.0.0.1:8080)
    #[arg(
        long,
        env = "SHADE_CONTROLLER_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    controller_url: String,

    /// Optional Bearer token for controller ingest authentication
    #[arg(long, env = "SHADE_INGEST_KEY")]
    ingest_key: Option<String>,

    /// Optional path to compiled shade_ebpf.o ELF object (uses embedded binary ELF when omitted)
    #[arg(long, env = "SHADE_EBPF_OBJ")]
    ebpf_obj: Option<PathBuf>,

    /// Optional transparent quarantine sinkhole IPv4 (e.g. 198.18.254.1) for shadow-only eBPF DNAT
    #[arg(long, env = "SHADE_SINKHOLE_IP")]
    sinkhole_ip: Option<Ipv4Addr>,

    /// Transparent sinkhole DNS port
    #[arg(long, env = "SHADE_SINKHOLE_DNS_PORT", default_value_t = 5353)]
    sinkhole_dns_port: u16,

    /// Transparent sinkhole catch-all TCP tarpit port
    #[arg(long, env = "SHADE_SINKHOLE_TCP_PORT", default_value_t = 19443)]
    sinkhole_tcp_port: u16,

    /// Worker name identifier
    #[arg(long, env = "SHADE_WORKER_NAME", default_value = "worker-0")]
    worker_name: String,

    /// Optional filter to reconcile only VMs placed on this worker
    #[arg(long, env = "SHADE_FILTER_WORKER")]
    filter_worker: Option<String>,

    /// Emit interval in seconds (5s hop over 10s rolling window)
    #[arg(long, default_value_t = 5)]
    emit_interval_sec: u64,

    /// Optional CSV recording path for ML dataset collection (`ml/collect.sh`)
    #[arg(long)]
    record_csv: Option<PathBuf>,

    /// Ground-truth class label when `--record-csv` is active
    #[arg(long, default_value = "benign")]
    record_label: String,

    /// Workload sub-label (e.g. benign-build, benign-ai-cpu, sim-miner-50pct)
    #[arg(long, default_value = "unknown")]
    record_workload: String,

    /// Unique VM run ID for grouped cross-validation (zero leakage)
    #[arg(long, default_value = "run-0")]
    record_run_id: String,

    /// Optional machine ID or name prefix filter when recording CSV
    #[arg(long)]
    record_target: Option<String>,

    /// Optional max duration in seconds before clean exit
    #[arg(long)]
    duration_sec: Option<u64>,

    /// Disable posting to controller HTTP API (useful in standalone CSV record mode)
    #[arg(long, default_value_t = false)]
    no_post: bool,
}

#[cfg(not(target_os = "linux"))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _args = Args::parse();
    anyhow::bail!("shade-agent requires a Linux Virtax worker host with eBPF/KVM support");
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,shade=debug")),
        )
        .init();

    let args = Args::parse();
    raise_nofile_limit(65536);
    tracing::info!(
        worker = %args.worker_name,
        ebpf_obj = ?args.ebpf_obj,
        sinkhole_ip = ?args.sinkhole_ip,
        controller = %args.controller_url,
        "starting shade-agent (zero-inspection: 0B guest RAM, 0B guest disk, 0B L7 payload)"
    );

    let mapper = HostMapper::from_env(args.filter_worker.clone()).await?;
    let sinkhole_cfg = args.sinkhole_ip.map(|ip| TransparentSinkholeConfig {
        sinkhole_ipv4: ip,
        sinkhole_dns_port: args.sinkhole_dns_port,
        sinkhole_tcp_port: args.sinkhole_tcp_port,
        veth_host_name: "shade-sk0".into(),
        veth_peer_name: "shade-sk1".into(),
    });
    let mut ebpf = EbpfCollector::load(args.ebpf_obj.as_deref(), sinkhole_cfg.as_ref())?;
    let mut compute = ComputeCollector::new();
    let mut pmu = PmuCollector::probe_and_new();
    let pmu_available = pmu.is_available();

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;

    let mut tracked_vms: HashMap<String, TrackedVm> = HashMap::new();
    let mut windows: HashMap<String, VmWindowState> = HashMap::new();
    let mut last_reconcile = Instant::now() - Duration::from_secs(10);
    let mut last_emit = Instant::now();
    let start_time = Instant::now();

    if let Some(ref csv_path) = args.record_csv {
        ensure_csv_header(csv_path)?;
    }

    let mut headers_delta_acc = 0u64;
    let mut kvm_exits_delta_acc = 0u64;
    let mut shadow_attempts_buf: Vec<SinkholeEvent> = Vec::new();
    let mut empty_reconcile_streak: u32 = 0;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut tick_interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received SIGINT, detaching TCX hooks cleanly (fail-open)");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM, detaching TCX hooks cleanly (fail-open)");
                break;
            }
            _ = tick_interval.tick() => {}
        }

        if let Some(max_sec) = args.duration_sec
            && start_time.elapsed() >= Duration::from_secs(max_sec)
        {
            tracing::info!(elapsed_sec = max_sec, "duration reached; exiting cleanly");
            break;
        }

        // 1. Reconcile tracked Virtax VMs every 2 seconds (multi-NIC safe!)
        if last_reconcile.elapsed() >= Duration::from_secs(2) {
            match mapper.reconcile().await {
                Ok(vms) => {
                    if vms.is_empty() && !tracked_vms.is_empty() && empty_reconcile_streak < 1 {
                        empty_reconcile_streak += 1;
                        tracing::debug!(
                            streak = empty_reconcile_streak,
                            "single transient empty reconcile skipped; will clear if empty again"
                        );
                    } else {
                        empty_reconcile_streak = if vms.is_empty() {
                            empty_reconcile_streak.saturating_add(1)
                        } else {
                            0
                        };
                        let mut active_ifaces: Vec<(u32, TapRole)> = Vec::new();
                        for v in vms.values() {
                            // A clone without a known IPv4 may send from none.
                            let role = |ip: Option<IpAddr>| match ip {
                                _ if !v.is_shadow_clone => TapRole::Production,
                                Some(IpAddr::V4(ip)) => TapRole::Shadow(ip),
                                _ => TapRole::Shadow(Ipv4Addr::UNSPECIFIED),
                            };
                            if v.nics.is_empty() {
                                if v.tap_ifindex != 0 {
                                    active_ifaces.push((v.tap_ifindex, role(v.guest_ip)));
                                }
                            } else {
                                for nic in &v.nics {
                                    if nic.tap_ifindex != 0 {
                                        active_ifaces.push((nic.tap_ifindex, role(nic.guest_ip)));
                                    }
                                }
                            }
                        }
                        let active_pids: Vec<u32> = vms
                            .values()
                            .filter(|v| v.vmm_pid != 0)
                            .map(|v| v.vmm_pid)
                            .collect();

                        ebpf.sync_targets(&active_ifaces, &active_pids);
                        compute.prune_dead(&active_pids);
                        pmu.prune_dead(&active_pids);
                        windows.retain(|mid, _| vms.contains_key(mid));

                        if vms.len() != tracked_vms.len() {
                            tracing::info!(
                                tracked_count = vms.len(),
                                attached_nics = active_ifaces.len(),
                                shadow_count = vms.values().filter(|v| v.is_shadow_clone).count(),
                                "reconciled tracked Virtax VMs"
                            );
                        }
                        tracked_vms = vms;
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "HostMapper reconcile failed (will retry)");
                }
            }
            last_reconcile = Instant::now();
        }

        // 2. Drain PERCPU eBPF counters, per-VM flow samples, SYN pulses, and shadow attempts
        let drain = ebpf.drain_1s();
        headers_delta_acc = headers_delta_acc.saturating_add(drain.total_headers_delta);
        kvm_exits_delta_acc = kvm_exits_delta_acc.saturating_add(drain.total_kvm_exits_delta);

        // Map EVERY attached NIC ifindex -> its owning TrackedVm
        let mut ifindex_to_vm: HashMap<u32, &TrackedVm> = HashMap::new();
        for v in tracked_vms.values() {
            if v.tap_ifindex != 0 {
                ifindex_to_vm.insert(v.tap_ifindex, v);
            }
            for nic in &v.nics {
                if nic.tap_ifindex != 0 {
                    ifindex_to_vm.insert(nic.tap_ifindex, v);
                }
            }
        }

        let now_mono_ns = monotonic_ns();
        for fs in drain.flow_samples {
            if let Some(vm) = ifindex_to_vm.get(&fs.ifindex) {
                windows
                    .entry(vm.machine_id.clone())
                    .or_default()
                    .push_flow_sample(
                        fs.ts_ns,
                        fs.dst_ip_hash,
                        fs.dst_port,
                        fs.proto,
                        fs.pkt_len as u64,
                    );
            }
        }

        for (ifindex, ts_ns, dst_ip_hash) in drain.syn_pulses {
            if let Some(vm) = ifindex_to_vm.get(&ifindex) {
                windows
                    .entry(vm.machine_id.clone())
                    .or_default()
                    .push_syn_pulse(ts_ns, dst_ip_hash);
            }
        }

        for sa in drain.shadow_attempts {
            if let Some(vm) = ifindex_to_vm.get(&sa.ifindex) {
                let kind = if sa.is_dns != 0 {
                    SinkholeEventKind::DnsQuery
                } else if sa.proto == 6 && (sa.tcp_flags & 0x02) != 0 && (sa.tcp_flags & 0x10) == 0
                {
                    SinkholeEventKind::TcpSyn
                } else if sa.proto == 6 {
                    SinkholeEventKind::TcpDataAttempt
                } else {
                    SinkholeEventKind::UdpAttempt
                };
                shadow_attempts_buf.push(SinkholeEvent {
                    timestamp: Utc::now(),
                    shadow_machine_id: Some(vm.machine_id.clone()),
                    shadow_ip: vm.guest_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    kind,
                    dst_port: sa.dst_port,
                    dst_ip_hash: sa.dst_ip_hash,
                    handshake_completed: false,
                    bytes_count: sa.pkt_len as u64,
                    rcode: (sa.is_dns != 0).then_some(sa.dns_rcode),
                    source: SinkholeEventSource::PreEgressTcx,
                });
            }
        }

        // 3. Aggregate across ALL NICs of each VM + sample per-VM compute & PMU
        for vm in tracked_vms.values() {
            let mut tick_ebpf = EbpfTickSample::default();
            if vm.nics.is_empty() {
                if let Some(sample) = drain.per_iface.get(&vm.tap_ifindex) {
                    tick_ebpf.add_iface_net(sample);
                }
            } else {
                for nic in &vm.nics {
                    if let Some(sample) = drain.per_iface.get(&nic.tap_ifindex) {
                        tick_ebpf.add_iface_net(sample);
                    }
                }
            }

            if let Some(kvm) = drain.per_pid_kvm.get(&vm.vmm_pid) {
                tick_ebpf.kvm_total_exits = kvm.total_exits;
                tick_ebpf.kvm_hlt_exits = kvm.hlt_exits;
                tick_ebpf.kvm_io_mmio_exits = kvm.io_mmio_exits;
                tick_ebpf.kvm_ept_npf_exits = kvm.ept_npf_exits;
            }

            let pmu_sample = if vm.vmm_pid != 0 {
                pmu.sample(vm.vmm_pid)
            } else {
                Default::default()
            };

            let compute_sample = if vm.vmm_pid != 0 {
                match compute.sample(vm.vmm_pid, vm.vcpu_count) {
                    Some(s) => s,
                    // First priming tick for a brand-new VMM PID: baseline compute + PMU FDs
                    // without polluting the 10s rolling window with a synthetic cpu_util=0.0 spike!
                    None => continue,
                }
            } else {
                Default::default()
            };

            let state = windows.entry(vm.machine_id.clone()).or_default();
            state.prune_old(now_mono_ns);
            state.push_tick(compute_sample, pmu_sample, tick_ebpf);
        }

        // 4. Every emit_interval_sec (5s), emit 28-feature vectors
        if last_emit.elapsed() >= Duration::from_secs(args.emit_interval_sec) {
            let now = Utc::now();
            let now_mono_emit = monotonic_ns();
            let mut batch_windows = Vec::with_capacity(tracked_vms.len());

            for vm in tracked_vms.values() {
                let Some(state) = windows.get(&vm.machine_id) else {
                    continue;
                };
                if state.tick_count() < 3 {
                    continue;
                }
                let features = state.build_feature_vector(pmu_available, now_mono_emit);

                if let Some(ref csv_path) = args.record_csv {
                    let matches_target = args
                        .record_target
                        .as_ref()
                        .is_none_or(|t| vm.machine_id == *t || vm.name.starts_with(t.as_str()));
                    if matches_target && !vm.is_shadow_clone {
                        let rec_label = vm
                            .labels
                            .get("shade.record_label")
                            .map(String::as_str)
                            .unwrap_or(&args.record_label);
                        let rec_workload = vm
                            .labels
                            .get("shade.record_workload")
                            .map(String::as_str)
                            .unwrap_or(&args.record_workload);
                        let rec_run_id = vm
                            .labels
                            .get("shade.record_run_id")
                            .map(String::as_str)
                            .unwrap_or(&args.record_run_id);
                        append_csv_row(
                            csv_path,
                            rec_label,
                            rec_workload,
                            rec_run_id,
                            &vm.machine_id,
                            pmu_available,
                            &features,
                        )?;
                    }
                }

                batch_windows.push(VmFeatureWindow {
                    machine_id: vm.machine_id.clone(),
                    machine_name: vm.name.clone(),
                    labels: vm.labels.clone(),
                    source_point_id: vm.source_point_id.clone(),
                    is_shadow_clone: vm.is_shadow_clone,
                    shadow_parent_id: vm.shadow_parent_id.clone(),
                    shadow_case_id: vm.shadow_case_id.clone(),
                    guest_ip: vm.guest_ip.map(|ip| ip.to_string()),
                    tap_ifname: vm.tap_ifname.clone(),
                    vmm_pid: vm.vmm_pid,
                    vcpu_count: vm.vcpu_count,
                    timestamp: now,
                    pmu_available,
                    features,
                });
            }

            let batch = FeatureIngestBatch {
                worker_id: args.worker_name.clone(),
                timestamp: now,
                pmu_available,
                host_free_ram_ratio: read_host_free_ram_ratio(),
                headers_observed_delta: headers_delta_acc,
                kvm_exits_delta: kvm_exits_delta_acc,
                windows: batch_windows,
                shadow_attempts: std::mem::take(&mut shadow_attempts_buf),
            };
            headers_delta_acc = 0;
            kvm_exits_delta_acc = 0;

            if !args.no_post {
                let url = format!(
                    "{}/api/v1/ingest/features",
                    args.controller_url.trim_end_matches('/')
                );
                let mut req = http.post(&url).json(&batch);
                if let Some(ref key) = args.ingest_key {
                    req = req.bearer_auth(key);
                }
                match req.send().await {
                    Ok(resp) if !resp.status().is_success() => {
                        tracing::warn!(
                            status = %resp.status(),
                            "controller rejected feature batch (check SHADE_INGEST_KEY)"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "failed to post feature batch to controller");
                    }
                    Ok(_) => {}
                }
            }

            last_emit = Instant::now();
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn raise_nofile_limit(target: u64) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
            let new_cur = target.min(lim.rlim_max);
            if new_cur > lim.rlim_cur {
                lim.rlim_cur = new_cur;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
            }
        }
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn ensure_csv_header(path: &PathBuf) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let needs_header = match std::fs::metadata(path) {
        Ok(m) => m.len() == 0,
        Err(_) => true,
    };
    if needs_header {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        write!(f, "label,workload,run_id,machine_id,pmu_available")?;
        for name in FEATURE_NAMES {
            write!(f, ",{name}")?;
        }
        writeln!(f)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn append_csv_row(
    path: &PathBuf,
    label: &str,
    workload: &str,
    run_id: &str,
    machine_id: &str,
    pmu_available: bool,
    fv: &shade_common::FeatureVector,
) -> anyhow::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    write!(
        f,
        "{label},{workload},{run_id},{machine_id},{}",
        if pmu_available { 1 } else { 0 }
    )?;
    for v in fv.to_array() {
        write!(f, ",{v:.6}")?;
    }
    writeln!(f)?;
    Ok(())
}

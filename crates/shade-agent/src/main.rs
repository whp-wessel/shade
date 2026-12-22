mod compute;
mod ebpf;
mod mapper;
mod pmu;
mod window;

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use clap::Parser;
use shade_common::{
    FEATURE_NAMES, FeatureIngestBatch, SinkholeEvent, SinkholeEventKind, TrackedVm, VmFeatureWindow,
};
use tracing_subscriber::EnvFilter;

use crate::compute::{ComputeCollector, read_host_free_ram_ratio};
use crate::ebpf::EbpfCollector;
use crate::mapper::HostMapper;
use crate::pmu::PmuCollector;
use crate::window::VmWindowState;

#[derive(Parser, Debug)]
#[command(
    name = "shade-agent",
    about = "Zero-inspection eBPF/KVM/PMU telemetry collector for Virtax worker nodes"
)]
struct Args {
    /// Controller base URL (e.g. http://127.0.0.1:8480)
    #[arg(
        long,
        env = "SHADE_CONTROLLER_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    controller_url: String,

    /// Optional Bearer token for controller ingest authentication
    #[arg(long, env = "SHADE_INGEST_KEY")]
    ingest_key: Option<String>,

    /// Path to compiled shade_ebpf.o ELF object
    #[arg(
        long,
        env = "SHADE_EBPF_OBJ",
        default_value = "crates/shade-ebpf/target/shade_ebpf.o"
    )]
    ebpf_obj: PathBuf,

    /// Worker name identifier
    #[arg(long, env = "SHADE_WORKER_NAME", default_value = "worker-0")]
    worker_name: String,

    /// Optional filter to reconcile only VMs placed on this worker
    #[arg(long, env = "SHADE_FILTER_WORKER")]
    filter_worker: Option<String>,

    /// Emit interval in seconds (spec.md: 5s hop over 10s rolling window)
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

    /// Optional max duration in seconds before clean exit (useful for benchmarks & recording)
    #[arg(long)]
    duration_sec: Option<u64>,

    /// Disable posting to controller HTTP API (useful in standalone CSV record mode)
    #[arg(long, default_value_t = false)]
    no_post: bool,
}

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
        ebpf_obj = %args.ebpf_obj.display(),
        controller = %args.controller_url,
        "starting shade-agent (zero-inspection: 0B guest RAM, 0B guest disk, 0B L7 payload)"
    );

    let mapper = HostMapper::from_env(args.filter_worker.clone()).await?;
    let mut ebpf = EbpfCollector::load(&args.ebpf_obj)?;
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

    // Ensure CSV header exists if recording
    if let Some(ref csv_path) = args.record_csv {
        ensure_csv_header(csv_path)?;
    }

    let mut headers_delta_acc = 0u64;
    let mut kvm_exits_delta_acc = 0u64;
    let mut shadow_attempts_buf: Vec<SinkholeEvent> = Vec::new();

    let mut tick_interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received SIGINT, detaching TCX hooks cleanly (fail-open)");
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

        // 1. Reconcile tracked Virtax VMs every 2 seconds
        if last_reconcile.elapsed() >= Duration::from_secs(2) {
            match mapper.reconcile().await {
                Ok(vms) => {
                    // Guard against transient 1-tick empty BPF map reads while VMs are active
                    if vms.is_empty() && !tracked_vms.is_empty() {
                        tracing::debug!(
                            "transient empty reconcile skipped; retaining active tracking"
                        );
                    } else {
                        let active_ifaces: Vec<(u32, bool)> = vms
                            .values()
                            .filter(|v| v.tap_ifindex != 0)
                            .map(|v| (v.tap_ifindex, v.is_shadow_clone))
                            .collect();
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

        // 2. Drain eBPF counters, SYN pulses, and shadow attempt events
        let drain = ebpf.drain_1s();
        headers_delta_acc = headers_delta_acc.saturating_add(drain.total_headers_delta);
        kvm_exits_delta_acc = kvm_exits_delta_acc.saturating_add(drain.total_kvm_exits_delta);

        let ifindex_to_vm: HashMap<u32, &TrackedVm> = tracked_vms
            .values()
            .filter(|v| v.tap_ifindex != 0)
            .map(|v| (v.tap_ifindex, v))
            .collect();

        let now_mono_ns = monotonic_ns();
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
                });
            }
        }

        // 3. Sample per-VM compute + PMU + merge eBPF 1s delta into rolling window
        for vm in tracked_vms.values() {
            let mut tick_ebpf = drain
                .per_iface
                .get(&vm.tap_ifindex)
                .cloned()
                .unwrap_or_default();
            if let Some(kvm) = drain.per_pid_kvm.get(&vm.vmm_pid) {
                tick_ebpf.kvm_total_exits = kvm.total_exits;
                tick_ebpf.kvm_hlt_exits = kvm.hlt_exits;
                tick_ebpf.kvm_io_mmio_exits = kvm.io_mmio_exits;
                tick_ebpf.kvm_ept_npf_exits = kvm.ept_npf_exits;
            }

            let compute_sample = if vm.vmm_pid != 0 {
                compute
                    .sample(
                        vm.vmm_pid,
                        vm.vcpu_count,
                        tick_ebpf.egress_bytes as f64,
                        tick_ebpf.ingress_bytes as f64,
                    )
                    .unwrap_or_default()
            } else {
                Default::default()
            };

            let pmu_sample = if vm.vmm_pid != 0 {
                pmu.sample(vm.vmm_pid)
            } else {
                Default::default()
            };

            let (ips_1s, ports_1s) = drain
                .per_iface_peers
                .get(&vm.tap_ifindex)
                .cloned()
                .unwrap_or_else(|| (HashSet::new(), HashSet::new()));

            let state = windows.entry(vm.machine_id.clone()).or_default();
            state.prune_old_pulses(now_mono_ns);
            state.push_tick(compute_sample, pmu_sample, tick_ebpf, ips_1s, ports_1s);
        }

        // 4. Every emit_interval_sec (5s), emit 28-feature vectors
        if last_emit.elapsed() >= Duration::from_secs(args.emit_interval_sec) {
            let now = Utc::now();
            let mut batch_windows = Vec::with_capacity(tracked_vms.len());

            for vm in tracked_vms.values() {
                let Some(state) = windows.get(&vm.machine_id) else {
                    continue;
                };
                // Need at least 3 ticks before emitting so CPU/KVM rates are meaningful
                if state.tick_count() < 3 {
                    continue;
                }
                let features = state.build_feature_vector(pmu_available);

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

            if !args.no_post && (!batch.windows.is_empty() || !batch.shadow_attempts.is_empty()) {
                let url = format!(
                    "{}/api/v1/ingest/features",
                    args.controller_url.trim_end_matches('/')
                );
                let mut req = http.post(&url).json(&batch);
                if let Some(ref key) = args.ingest_key {
                    req = req.bearer_auth(key);
                }
                if let Err(err) = req.send().await {
                    tracing::debug!(error = %err, "failed to post feature batch to controller");
                }
            }

            last_emit = Instant::now();
        }
    }

    Ok(())
}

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

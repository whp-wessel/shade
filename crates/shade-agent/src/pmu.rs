#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Linux `perf_event_open` hardware PMU collector with automatic graceful degradation.
/// Enumerates all TIDs in `/proc/<vmm_pid>/task/` so already-running vCPU threads are measured!
/// Probes hardware counters on startup; if unsupported, sets `available = false` so
/// `shade-controller` selects `model_host_nopmu.json`.
#[derive(Debug, Clone, Default)]
pub struct PmuSample {
    pub ipc: f64,
    pub llc_miss_ratio: f64,
    pub branch_miss_ratio: f64,
}

#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period_or_freq: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events_or_watermark: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    __reserved_2: u16,
    aux_sample_size: u32,
    __reserved_3: u32,
    sig_data: u64,
    config3: u64,
}

#[repr(C)]
#[derive(Default)]
struct PerfReadVal {
    value: u64,
    time_enabled: u64,
    time_running: u64,
}

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
const PERF_COUNT_HW_CACHE_REFERENCES: u64 = 2;
const PERF_COUNT_HW_CACHE_MISSES: u64 = 3;
const PERF_COUNT_HW_BRANCH_INSTRUCTIONS: u64 = 4;
const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;

const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;
const PERF_FLAG_FD_CLOEXEC: u64 = 1 << 3;

#[cfg(target_os = "linux")]
struct CounterPair {
    fd: OwnedFd,
    prev_scaled: u64,
}

#[cfg(target_os = "linux")]
struct TidCounters {
    instructions: CounterPair,
    cycles: CounterPair,
    cache_refs: Option<CounterPair>,
    cache_misses: Option<CounterPair>,
    branches: Option<CounterPair>,
    branch_misses: Option<CounterPair>,
}

#[cfg(target_os = "linux")]
pub struct PmuCollector {
    available: bool,
    // vmm_pid -> (tid -> TidCounters)
    pids: HashMap<u32, HashMap<u32, TidCounters>>,
}

#[cfg(target_os = "linux")]
impl PmuCollector {
    pub fn probe_and_new() -> Self {
        let ok = open_hw_counter(0, PERF_COUNT_HW_INSTRUCTIONS).is_some()
            && open_hw_counter(0, PERF_COUNT_HW_CPU_CYCLES).is_some();
        if ok {
            tracing::info!("hardware PMU probe succeeded (per-vCPU TID perf_event_open enabled)");
        } else {
            tracing::warn!(
                "hardware PMU unavailable on this host; enabling graceful no_pmu fallback"
            );
        }
        Self {
            available: ok,
            pids: HashMap::new(),
        }
    }

    pub fn is_available(&self) -> bool {
        self.available
    }

    pub fn sample(&mut self, vmm_pid: u32) -> PmuSample {
        if !self.available {
            return PmuSample::default();
        }
        let tids = list_process_tids(vmm_pid);
        if tids.is_empty() {
            return PmuSample::default();
        }
        let tid_set: HashSet<u32> = tids.iter().copied().collect();
        let entry = self.pids.entry(vmm_pid).or_default();
        entry.retain(|tid, _| tid_set.contains(tid));

        for tid in tids {
            if let std::collections::hash_map::Entry::Vacant(v) = entry.entry(tid)
                && let Some(tc) = open_tid_counters(tid)
            {
                v.insert(tc);
            }
        }

        let mut d_ins = 0u64;
        let mut d_cyc = 0u64;
        let mut d_cref = 0u64;
        let mut d_cmiss = 0u64;
        let mut d_br = 0u64;
        let mut d_bmiss = 0u64;

        for tc in entry.values_mut() {
            d_ins = d_ins.saturating_add(read_delta(&mut tc.instructions));
            d_cyc = d_cyc.saturating_add(read_delta(&mut tc.cycles));
            if let Some(c) = tc.cache_refs.as_mut() {
                d_cref = d_cref.saturating_add(read_delta(c));
            }
            if let Some(c) = tc.cache_misses.as_mut() {
                d_cmiss = d_cmiss.saturating_add(read_delta(c));
            }
            if let Some(c) = tc.branches.as_mut() {
                d_br = d_br.saturating_add(read_delta(c));
            }
            if let Some(c) = tc.branch_misses.as_mut() {
                d_bmiss = d_bmiss.saturating_add(read_delta(c));
            }
        }

        let ipc = if d_cyc > 1000 {
            (d_ins as f64 / d_cyc as f64).clamp(0.0, 8.0)
        } else {
            0.0
        };
        let llc_miss_ratio = if d_cref > 100 {
            (d_cmiss as f64 / d_cref as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let branch_miss_ratio = if d_br > 100 {
            (d_bmiss as f64 / d_br as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        PmuSample {
            ipc,
            llc_miss_ratio,
            branch_miss_ratio,
        }
    }

    pub fn prune_dead(&mut self, active_pids: &[u32]) {
        self.pids.retain(|pid, _| active_pids.contains(pid));
    }
}

#[cfg(target_os = "linux")]
fn list_process_tids(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return out;
    };
    for e in entries.flatten() {
        if let Some(s) = e.file_name().to_str()
            && let Ok(tid) = s.parse::<u32>()
        {
            // Skip tokio async runtime threads; only measure vCPU / VMM execution threads
            let comm =
                fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).unwrap_or_default();
            if comm.trim().starts_with("tokio-") {
                continue;
            }
            out.push(tid);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn open_tid_counters(tid: u32) -> Option<TidCounters> {
    let tid_i32 = tid as i32;
    let ins_fd = open_hw_counter(tid_i32, PERF_COUNT_HW_INSTRUCTIONS)?;
    let cyc_fd = open_hw_counter(tid_i32, PERF_COUNT_HW_CPU_CYCLES)?;
    let cref_fd = open_hw_counter(tid_i32, PERF_COUNT_HW_CACHE_REFERENCES);
    let cmiss_fd = open_hw_counter(tid_i32, PERF_COUNT_HW_CACHE_MISSES);
    let br_fd = open_hw_counter(tid_i32, PERF_COUNT_HW_BRANCH_INSTRUCTIONS);
    let bmiss_fd = open_hw_counter(tid_i32, PERF_COUNT_HW_BRANCH_MISSES);

    let mut tc = TidCounters {
        instructions: CounterPair {
            fd: ins_fd,
            prev_scaled: 0,
        },
        cycles: CounterPair {
            fd: cyc_fd,
            prev_scaled: 0,
        },
        cache_refs: cref_fd.map(|fd| CounterPair { fd, prev_scaled: 0 }),
        cache_misses: cmiss_fd.map(|fd| CounterPair { fd, prev_scaled: 0 }),
        branches: br_fd.map(|fd| CounterPair { fd, prev_scaled: 0 }),
        branch_misses: bmiss_fd.map(|fd| CounterPair { fd, prev_scaled: 0 }),
    };
    let _ = read_delta(&mut tc.instructions);
    let _ = read_delta(&mut tc.cycles);
    if let Some(c) = tc.cache_refs.as_mut() {
        let _ = read_delta(c);
    }
    if let Some(c) = tc.cache_misses.as_mut() {
        let _ = read_delta(c);
    }
    if let Some(c) = tc.branches.as_mut() {
        let _ = read_delta(c);
    }
    if let Some(c) = tc.branch_misses.as_mut() {
        let _ = read_delta(c);
    }
    Some(tc)
}

#[cfg(target_os = "linux")]
fn open_hw_counter(tid: i32, config: u64) -> Option<OwnedFd> {
    let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
    attr.type_ = PERF_TYPE_HARDWARE;
    attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
    attr.config = config;
    attr.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
    // Count both host+guest execution of vCPU thread (exclude_guest = 0, exclude_hv = 0)
    attr.flags = 0;

    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            tid,
            -1i32, // any CPU
            -1i32, // no group
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if fd < 0 {
        None
    } else {
        Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

#[cfg(target_os = "linux")]
fn read_delta(pair: &mut CounterPair) -> u64 {
    let mut val = PerfReadVal::default();
    let n = unsafe {
        libc::read(
            pair.fd.as_raw_fd(),
            &mut val as *mut PerfReadVal as *mut libc::c_void,
            std::mem::size_of::<PerfReadVal>(),
        )
    };
    if n as usize != std::mem::size_of::<PerfReadVal>() || val.time_running == 0 {
        return 0;
    }
    let scaled = if val.time_enabled > val.time_running {
        ((val.value as u128) * (val.time_enabled as u128) / (val.time_running as u128)) as u64
    } else {
        val.value
    };
    let delta = scaled.saturating_sub(pair.prev_scaled);
    pair.prev_scaled = scaled;
    delta
}

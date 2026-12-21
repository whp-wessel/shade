use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

/// Per-VM compute, disk/storage I/O, and RSS sample read strictly from non-memory /proc files:
///   - /proc/<pid>/stat          (CPU ticks only)
///   - /proc/<pid>/io            (rchar/wchar/read_bytes/write_bytes counters only)
///   - /proc/<pid>/smaps_rollup  (Rss: summary line only)
///
/// HARD PRIVACY INVARIANT: Never reads guest RAM, block devices, or filesystems.
#[derive(Debug, Clone, Default)]
pub struct ComputeSample {
    pub cpu_util: f64,       // 0.0 ..= 1.0+ normalized by vcpu_count
    pub disk_read_bps: f64,  // bytes/sec
    pub disk_write_bps: f64, // bytes/sec
    pub rss_growth_bps: f64, // bytes/sec
}

#[derive(Debug, Clone)]
struct PrevProcState {
    cpu_ticks: u64,
    read_bytes: u64,
    write_bytes: u64,
    rss_bytes: u64,
    ts: Instant,
}

pub struct ComputeCollector {
    prev: HashMap<u32, PrevProcState>,
    ticks_per_sec: f64,
}

impl ComputeCollector {
    pub fn new() -> Self {
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let ticks_per_sec = if ticks > 0 { ticks as f64 } else { 100.0 };
        Self {
            prev: HashMap::new(),
            ticks_per_sec,
        }
    }

    /// Sample one VMM process. `tap_net_rx_bps` and `tap_net_tx_bps` are subtracted from
    /// `/proc/<pid>/io` `rchar`/`wchar` when Virtax routes block I/O over `blocks.sock` so
    /// network TAP socket traffic isn't miscounted as disk I/O.
    pub fn sample(
        &mut self,
        vmm_pid: u32,
        vcpu_count: u32,
        tap_net_tx_bps: f64,
        tap_net_rx_bps: f64,
    ) -> Option<ComputeSample> {
        let now = Instant::now();
        let cpu_ticks = read_proc_cpu_ticks(vmm_pid)?;
        let (rchar, wchar, read_blk, write_blk) = read_proc_io(vmm_pid).unwrap_or((0, 0, 0, 0));
        let rss_bytes = read_proc_rss_bytes(vmm_pid).unwrap_or(0);

        // Virtax VMM performs disk I/O via Unix socket `blocks.sock`, which increments rchar/wchar
        // rather than direct page-cache read_bytes/write_bytes. Combine max(direct, char_io) and
        // subtract TAP network byte rates after computing deltas.
        let eff_read = read_blk.max(rchar);
        let eff_write = write_blk.max(wchar);

        let sample = if let Some(prev) = self.prev.get(&vmm_pid) {
            let dt = now.duration_since(prev.ts).as_secs_f64().max(0.05);
            let d_ticks = cpu_ticks.saturating_sub(prev.cpu_ticks) as f64;
            let vcpus = vcpu_count.max(1) as f64;
            let cpu_util = (d_ticks / self.ticks_per_sec) / (dt * vcpus);

            let raw_read_bps = eff_read.saturating_sub(prev.read_bytes) as f64 / dt;
            let raw_write_bps = eff_write.saturating_sub(prev.write_bytes) as f64 / dt;

            // Subtract TAP network read/write rates (VMM reads from TAP = VM egress; writes to TAP = VM ingress)
            let disk_read_bps = (raw_read_bps - tap_net_tx_bps).max(0.0);
            let disk_write_bps = (raw_write_bps - tap_net_rx_bps).max(0.0);
            let rss_growth_bps = (rss_bytes as f64 - prev.rss_bytes as f64) / dt;

            ComputeSample {
                cpu_util: cpu_util.clamp(0.0, 2.0),
                disk_read_bps,
                disk_write_bps,
                rss_growth_bps,
            }
        } else {
            ComputeSample::default()
        };

        self.prev.insert(
            vmm_pid,
            PrevProcState {
                cpu_ticks,
                read_bytes: eff_read,
                write_bytes: eff_write,
                rss_bytes,
                ts: now,
            },
        );
        Some(sample)
    }

    pub fn prune_dead(&mut self, active_pids: &[u32]) {
        self.prev.retain(|pid, _| active_pids.contains(pid));
    }
}

impl Default for ComputeCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Read host available memory ratio (`MemAvailable / MemTotal`) from `/proc/meminfo`.
pub fn read_host_free_ram_ratio() -> f64 {
    let Ok(content) = fs::read_to_string("/proc/meminfo") else {
        return 1.0;
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = parse_meminfo_kb(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = parse_meminfo_kb(rest);
        }
    }
    if total_kb == 0 {
        1.0
    } else {
        (avail_kb as f64 / total_kb as f64).clamp(0.0, 1.0)
    }
}

fn parse_meminfo_kb(rest: &str) -> u64 {
    rest.split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_proc_cpu_ticks(pid: u32) -> Option<u64> {
    let path = format!("/proc/{pid}/stat");
    let content = fs::read_to_string(path).ok()?;
    // Fields after the closing ')' of comm: state is index 0, utime is 11, stime is 12.
    let close_paren = content.rfind(')')?;
    let rest = content.get(close_paren + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

fn read_proc_io(pid: u32) -> Option<(u64, u64, u64, u64)> {
    let path = format!("/proc/{pid}/io");
    let content = fs::read_to_string(path).ok()?;
    let mut rchar = 0;
    let mut wchar = 0;
    let mut read_bytes = 0;
    let mut write_bytes = 0;
    for line in content.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim().parse::<u64>().unwrap_or(0);
            match k {
                "rchar" => rchar = val,
                "wchar" => wchar = val,
                "read_bytes" => read_bytes = val,
                "write_bytes" => write_bytes = val,
                _ => {}
            }
        }
    }
    Some((rchar, wchar, read_bytes, write_bytes))
}

fn read_proc_rss_bytes(pid: u32) -> Option<u64> {
    let rollup = format!("/proc/{pid}/smaps_rollup");
    if Path::new(&rollup).exists()
        && let Ok(content) = fs::read_to_string(&rollup)
    {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("Rss:") {
                return Some(parse_meminfo_kb(rest).saturating_mul(1024));
            }
        }
    }
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return Some(parse_meminfo_kb(rest).saturating_mul(1024));
        }
    }
    None
}

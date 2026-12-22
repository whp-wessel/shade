use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use shade_common::{
    LABEL_SHADE_CASE, LABEL_SHADE_PARENT, LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW, TrackedVm,
};
use tokio::time::timeout;
use virtax::Client;

const VIRTAX_TAPS_PIN: &str = "/sys/fs/bpf/virtax-net/VIRTAX_TAPS";

/// Authoritative host-to-Virtax VM mapper (Phase 0 verified):
///   1. Virtax API `machines().list()` -> `guest_ip <-> MachineId`, labels, point ancestry, vCPU count
///   2. Read-only pinned BPF map `/sys/fs/bpf/virtax-net/VIRTAX_TAPS` -> `tap_ifindex <-> guest_ip`
///   3. `/proc/*/comm == "virtax-vmm"` + `/proc/<pid>/fdinfo/*` (`iff:\t<tap>`) -> `tap_ifname <-> vmm_pid`
///
/// HARD PRIVACY INVARIANT: Never reads guest memory, guest block devices, or in-guest exec/fs APIs.
pub struct HostMapper {
    client: Client,
    worker_name: Option<String>,
}

impl HostMapper {
    pub async fn from_env(worker_name: Option<String>) -> anyhow::Result<Self> {
        let client = timeout(Duration::from_secs(20), Client::from_env()).await??;
        Ok(Self {
            client,
            worker_name,
        })
    }

    /// Reconcile running Virtax VMs on this worker into an authoritative `MachineId -> TrackedVm` map.
    pub async fn reconcile(&self) -> anyhow::Result<HashMap<String, TrackedVm>> {
        let machines = timeout(Duration::from_secs(15), self.client.machines().list()).await??;

        // 1. Read Virtax's pinned VIRTAX_TAPS map (key: u32 ifindex, val: u32 ipv4)
        let ip_to_tap_idx = read_virtax_taps_map();

        // 2. Scan /sys/class/net for ifindex <-> ifname
        let (idx_to_name, name_to_idx) = scan_net_ifaces();

        // 3. Scan /proc/*/comm == "virtax-vmm" and parse fdinfo `iff:` lines for tap_ifname -> vmm_pid
        let tap_to_pid = scan_virtax_vmm_taps();

        let mut out = HashMap::new();
        for m in machines {
            let phase = format!("{:?}", m.phase).to_lowercase();
            if phase != "running" {
                continue;
            }
            let worker =
                m.on.as_ref()
                    .map(|w| w.to_string())
                    .unwrap_or_else(|| "unknown".into());
            if let Some(ref filter) = self.worker_name
                && &worker != filter
            {
                continue;
            }

            let guest_ip_str = m.shape.nets().next().and_then(|n| n.address.clone());
            let guest_ip: Option<IpAddr> = guest_ip_str.as_deref().and_then(|s| s.parse().ok());

            let tap_ifindex = guest_ip
                .and_then(|ip| match ip {
                    IpAddr::V4(v4) => ip_to_tap_idx.get(&v4).copied(),
                    IpAddr::V6(_) => None,
                })
                .unwrap_or(0);

            let tap_ifname = if tap_ifindex != 0 {
                idx_to_name.get(&tap_ifindex).cloned().unwrap_or_default()
            } else {
                String::new()
            };

            let (vmm_pid, resolved_ifname, resolved_ifindex) = if !tap_ifname.is_empty() {
                let pid = tap_to_pid.get(&tap_ifname).copied().unwrap_or(0);
                (pid, tap_ifname, tap_ifindex)
            } else {
                (0, String::new(), 0)
            };

            // If we couldn't resolve either a VMM PID or TAP (e.g. VM on another worker or still starting), skip.
            if vmm_pid == 0 && resolved_ifindex == 0 {
                continue;
            }

            // Ensure ifindex is consistent if we only knew name
            let final_ifindex = if resolved_ifindex != 0 {
                resolved_ifindex
            } else {
                name_to_idx.get(&resolved_ifname).copied().unwrap_or(0)
            };

            let cgroup_path = if vmm_pid != 0 {
                read_proc_cgroup(vmm_pid)
            } else {
                PathBuf::from("/sys/fs/cgroup")
            };

            let labels: BTreeMap<String, String> = m.labels;
            let is_shadow_clone = labels
                .get(LABEL_SHADE_ROLE)
                .is_some_and(|v| v == LABEL_SHADE_ROLE_SHADOW);
            let shadow_parent_id = labels.get(LABEL_SHADE_PARENT).cloned();
            let shadow_case_id = labels.get(LABEL_SHADE_CASE).cloned();

            let machine_id = m.id.to_string();
            out.insert(
                machine_id.clone(),
                TrackedVm {
                    machine_id,
                    name: m.name,
                    worker,
                    labels,
                    source_point_id: m.from.map(|p| p.to_string()),
                    is_shadow_clone,
                    shadow_parent_id,
                    shadow_case_id,
                    vmm_pid,
                    vcpu_count: m.shape.cpus.max(1),
                    cgroup_path,
                    tap_ifname: resolved_ifname,
                    tap_ifindex: final_ifindex,
                    guest_ip,
                    nics: vec![],
                },
            );
        }

        Ok(out)
    }
}

/// Read-only inspection of Virtax's pinned `VIRTAX_TAPS` BPF map (`u32 ifindex -> u32 ipv4`).
fn read_virtax_taps_map() -> HashMap<Ipv4Addr, u32> {
    let mut ip_to_idx = HashMap::new();
    let Ok(map_data) = MapData::from_pin(VIRTAX_TAPS_PIN) else {
        tracing::debug!(path = VIRTAX_TAPS_PIN, "VIRTAX_TAPS pin not yet available");
        return ip_to_idx;
    };
    let map = Map::HashMap(map_data);
    let Ok(bpf_map) = BpfHashMap::<_, u32, u32>::try_from(map) else {
        tracing::warn!("failed to open VIRTAX_TAPS as HashMap<u32, u32>");
        return ip_to_idx;
    };
    for entry in bpf_map.iter().flatten() {
        let (ifindex, raw_ip) = entry;
        // Virtax stores IPv4 in network byte order (big-endian bytes in memory -> from_ne_bytes)
        let ip_be = Ipv4Addr::from(raw_ip.to_be());
        let ip_ne = Ipv4Addr::from(raw_ip.to_ne_bytes());
        // Insert both interpretations if one is in 10.64.0.0/10 (Virtax default range), prioritizing 10.x
        if ip_ne.octets()[0] == 10 {
            ip_to_idx.insert(ip_ne, ifindex);
        } else if ip_be.octets()[0] == 10 {
            ip_to_idx.insert(ip_be, ifindex);
        } else {
            ip_to_idx.insert(ip_ne, ifindex);
            ip_to_idx.insert(ip_be, ifindex);
        }
    }
    ip_to_idx
}

fn scan_net_ifaces() -> (HashMap<u32, String>, HashMap<String, u32>) {
    let mut idx_to_name = HashMap::new();
    let mut name_to_idx = HashMap::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return (idx_to_name, name_to_idx);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let idx_path = entry.path().join("ifindex");
        if let Ok(raw) = fs::read_to_string(idx_path)
            && let Ok(idx) = raw.trim().parse::<u32>()
        {
            idx_to_name.insert(idx, name.clone());
            name_to_idx.insert(name, idx);
        }
    }
    (idx_to_name, name_to_idx)
}

/// Scans `/proc/<pid>/comm` for `virtax-vmm` and inspects `/proc/<pid>/fdinfo/*` for `iff:\t<tap>`.
fn scan_virtax_vmm_taps() -> HashMap<String, u32> {
    let mut tap_to_pid = HashMap::new();
    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return tap_to_pid;
    };
    for entry in proc_dir.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let comm_path = entry.path().join("comm");
        let Ok(comm) = fs::read_to_string(comm_path) else {
            continue;
        };
        if comm.trim() != "virtax-vmm" {
            continue;
        }
        let fdinfo_dir = entry.path().join("fdinfo");
        let Ok(fds) = fs::read_dir(fdinfo_dir) else {
            continue;
        };
        for fd_entry in fds.flatten() {
            let Ok(content) = fs::read_to_string(fd_entry.path()) else {
                continue;
            };
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("iff:") {
                    let tap = rest.trim();
                    if !tap.is_empty() {
                        tap_to_pid.insert(tap.to_string(), pid);
                    }
                }
            }
        }
    }
    tap_to_pid
}

fn read_proc_cgroup(pid: u32) -> PathBuf {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return PathBuf::from("/sys/fs/cgroup");
    };
    for line in raw.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let trimmed = rel.trim().trim_start_matches('/');
            return PathBuf::from("/sys/fs/cgroup").join(trimmed);
        }
    }
    PathBuf::from("/sys/fs/cgroup")
}

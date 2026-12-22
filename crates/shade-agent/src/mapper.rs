use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::time::Duration;

use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use shade_common::{
    LABEL_SHADE_CASE, LABEL_SHADE_PARENT, LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW, TrackedNic,
    TrackedVm, source_point_id,
};
use tokio::time::timeout;
use virtax::Client;

const VIRTAX_TAPS_PIN: &str = "/sys/fs/bpf/virtax-net/VIRTAX_TAPS";

type VirtaxTapsBpfMap = BpfHashMap<MapData, u32, u32>;

#[derive(Default)]
struct CachedTapsMap {
    map: Option<VirtaxTapsBpfMap>,
    inode: Option<(u64, u64)>,
}

/// Authoritative host-to-Virtax VM mapper supporting Multi-NIC VMs (`eth0`, `eth1`, ...):
///   1. Virtax API `machines().list()` -> ALL attached NICs (`guest_ip <-> MachineId`), labels, point ancestry
///   2. Cached read-only pinned BPF map `/sys/fs/bpf/virtax-net/VIRTAX_TAPS` -> `tap_ifindex <-> guest_ip`
///      (deterministic network-byte-order IPv4 decoding; 0 `BPF_OBJ_GET`/sec steady state)
///   3. `/proc/*/comm == "virtax-vmm"` + `/proc/<pid>/fdinfo/*` (`iff:\t<tap>`) -> `tap_ifname <-> vmm_pid`
///
/// HARD PRIVACY INVARIANT: Never reads guest memory, guest block devices, or in-guest exec/fs APIs.
pub struct HostMapper {
    client: Client,
    worker_name: Option<String>,
    taps_map: Mutex<CachedTapsMap>,
}

impl HostMapper {
    pub async fn from_env(worker_name: Option<String>) -> anyhow::Result<Self> {
        let client = timeout(Duration::from_secs(20), Client::from_env()).await??;
        Ok(Self {
            client,
            worker_name,
            taps_map: Mutex::new(CachedTapsMap::default()),
        })
    }

    pub async fn reconcile(&self) -> anyhow::Result<HashMap<String, TrackedVm>> {
        let machines = timeout(Duration::from_secs(15), self.client.machines().list()).await??;

        let ip_to_tap_idx = self.read_virtax_taps_map();
        let (idx_to_name, name_to_idx) = scan_net_ifaces();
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

            // Resolve EVERY attached NIC on the VM (multi-NIC safe!)
            let mut nics = Vec::new();
            let mut vmm_pid = 0u32;

            for net in m.shape.nets() {
                let guest_ip: Option<IpAddr> = net.address.as_deref().and_then(|s| s.parse().ok());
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

                if vmm_pid == 0 && !tap_ifname.is_empty() {
                    vmm_pid = tap_to_pid.get(&tap_ifname).copied().unwrap_or(0);
                }

                let final_idx = if tap_ifindex != 0 {
                    tap_ifindex
                } else {
                    name_to_idx.get(&tap_ifname).copied().unwrap_or(0)
                };

                if final_idx != 0 || guest_ip.is_some() {
                    nics.push(TrackedNic {
                        net_name: net.name.clone(),
                        tap_ifname,
                        tap_ifindex: final_idx,
                        guest_ip,
                    });
                }
            }

            let primary_ifindex = nics
                .iter()
                .find(|n| n.tap_ifindex != 0)
                .map(|n| n.tap_ifindex)
                .unwrap_or(0);
            if vmm_pid == 0 && primary_ifindex == 0 {
                continue;
            }

            let primary_ifname = nics
                .iter()
                .find(|n| !n.tap_ifname.is_empty())
                .map(|n| n.tap_ifname.clone())
                .unwrap_or_default();
            let primary_ip = nics.iter().find_map(|n| n.guest_ip);

            let labels: BTreeMap<String, String> = m.labels;
            let is_shadow_clone = labels
                .get(LABEL_SHADE_ROLE)
                .is_some_and(|v| v == LABEL_SHADE_ROLE_SHADOW);
            let shadow_parent_id = labels.get(LABEL_SHADE_PARENT).cloned();
            let shadow_case_id = labels.get(LABEL_SHADE_CASE).cloned();

            let source_point_id = source_point_id(&labels, m.from.map(|p| p.to_string()));

            let machine_id = m.id.to_string();
            out.insert(
                machine_id.clone(),
                TrackedVm {
                    machine_id,
                    name: m.name,
                    worker,
                    labels,
                    source_point_id,
                    is_shadow_clone,
                    shadow_parent_id,
                    shadow_case_id,
                    vmm_pid,
                    vcpu_count: m.shape.cpus.max(1),
                    tap_ifname: primary_ifname,
                    tap_ifindex: primary_ifindex,
                    guest_ip: primary_ip,
                    nics,
                },
            );
        }

        Ok(out)
    }

    /// Cached read-only inspection of Virtax's pinned `VIRTAX_TAPS` BPF map (`u32 ifindex -> u32 ipv4`).
    /// Reopens only on pin-file inode rotation (e.g. `virtax-worker` restart).
    fn read_virtax_taps_map(&self) -> HashMap<Ipv4Addr, u32> {
        let mut ip_to_idx = HashMap::new();
        let cur_inode = fs::metadata(VIRTAX_TAPS_PIN)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        let Some(ino) = cur_inode else {
            tracing::debug!(path = VIRTAX_TAPS_PIN, "VIRTAX_TAPS pin not yet available");
            return ip_to_idx;
        };

        let mut cache = self.taps_map.lock().unwrap_or_else(|e| e.into_inner());
        if cache.map.is_none() || cache.inode != Some(ino) {
            match MapData::from_pin(VIRTAX_TAPS_PIN)
                .ok()
                .and_then(|md| BpfHashMap::<_, u32, u32>::try_from(Map::HashMap(md)).ok())
            {
                Some(m) => {
                    cache.map = Some(m);
                    cache.inode = Some(ino);
                }
                None => {
                    tracing::warn!("failed to open VIRTAX_TAPS as HashMap<u32, u32>");
                    cache.map = None;
                    cache.inode = None;
                    return ip_to_idx;
                }
            }
        }

        if let Some(ref bpf_map) = cache.map {
            for (ifindex, raw_ip) in bpf_map.iter().flatten() {
                let ip = Ipv4Addr::from(raw_ip.to_ne_bytes());
                ip_to_idx.insert(ip, ifindex);
            }
        }
        ip_to_idx
    }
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

use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use aya::Pod;
#[cfg(target_os = "linux")]
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
#[cfg(target_os = "linux")]
use parking_lot::Mutex;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct ShadowNatKey {
    shadow_ip: u32,
    sport: u16,
    proto: u8,
    pad: u8,
}
#[cfg(target_os = "linux")]
unsafe impl Pod for ShadowNatKey {}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct ShadowNatVal {
    orig_daddr: u32,
    shadow_tap_ifindex: u32,
    orig_dst_ip_hash: u64,
    ts_ns: u64,
    orig_dport: u16,
    shadow_mac: [u8; 6],
    gw_mac: [u8; 6],
    pad: u16,
}
#[cfg(target_os = "linux")]
unsafe impl Pod for ShadowNatVal {}

#[cfg(target_os = "linux")]
type ShadowNatBpfMap = BpfHashMap<MapData, ShadowNatKey, ShadowNatVal>;

#[cfg(target_os = "linux")]
struct CachedNatState {
    map: Option<ShadowNatBpfMap>,
    inode: Option<(u64, u64)>, // (st_dev, st_ino)
    last_stat_check: Instant,
}

/// Read-only cached lookup into the pinned eBPF `SHADOW_NAT` map (`/sys/fs/bpf/shade/SHADOW_NAT`)
/// to recover the shadow clone's true original destination port and keyed IP hash
/// (NEVER logs raw destination IPs or L7 payloads).
///
/// Caches the opened BPF map FD so scan storms (`6,000+` connections/sec) incur **0 `BPF_OBJ_GET`
/// syscalls/sec** in steady state, reopening only on lookup error or pin-file inode rotation.
#[derive(Clone)]
pub struct ShadowNatLookup {
    pin_path: PathBuf,
    #[cfg(target_os = "linux")]
    cache: Arc<Mutex<CachedNatState>>,
}

impl std::fmt::Debug for ShadowNatLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowNatLookup")
            .field("pin_path", &self.pin_path)
            .finish()
    }
}

impl ShadowNatLookup {
    pub fn new(pin_path: PathBuf) -> Self {
        Self {
            pin_path,
            #[cfg(target_os = "linux")]
            cache: Arc::new(Mutex::new(CachedNatState {
                map: None,
                inode: None,
                last_stat_check: Instant::now() - Duration::from_secs(60),
            })),
        }
    }

    #[cfg(target_os = "linux")]
    fn stat_inode(&self) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&self.pin_path).ok()?;
        Some((meta.dev(), meta.ino()))
    }

    #[cfg(target_os = "linux")]
    fn open_pinned_map(&self) -> Option<(ShadowNatBpfMap, (u64, u64))> {
        let inode = self.stat_inode()?;
        let map_data = MapData::from_pin(&self.pin_path).ok()?;
        let map = Map::HashMap(map_data);
        let bpf_map = BpfHashMap::<MapData, ShadowNatKey, ShadowNatVal>::try_from(map).ok()?;
        Some((bpf_map, inode))
    }

    /// Returns `(orig_dport, orig_dst_ip_hash)` for `(shadow_peer, proto)`.
    #[cfg(target_os = "linux")]
    pub fn lookup(&self, peer: SocketAddr, proto: u8) -> Option<(u16, u64)> {
        let std::net::IpAddr::V4(v4) = peer.ip() else {
            return None;
        };
        let key = ShadowNatKey {
            shadow_ip: u32::from_ne_bytes(v4.octets()),
            sport: peer.port(),
            proto,
            pad: 0,
        };

        let mut guard = self.cache.lock();

        // Periodically check pin inode (every 5s) so an agent restart rotates the cached FD cleanly
        let need_reopen = if guard.map.is_none() {
            true
        } else if guard.last_stat_check.elapsed() >= Duration::from_secs(5) {
            guard.last_stat_check = Instant::now();
            self.stat_inode() != guard.inode
        } else {
            false
        };

        if need_reopen {
            guard.last_stat_check = Instant::now();
            if let Some((m, ino)) = self.open_pinned_map() {
                guard.map = Some(m);
                guard.inode = Some(ino);
            } else {
                guard.map = None;
                guard.inode = None;
                return None;
            }
        }

        if let Some(ref m) = guard.map
            && let Ok(val) = m.get(&key, 0)
        {
            return Some((val.orig_dport, val.orig_dst_ip_hash));
        }

        // Lookup missed — check once if pin inode rotated (e.g., shade-agent restarted <5s ago)
        let cur_ino = self.stat_inode();
        if cur_ino.is_some() && cur_ino != guard.inode {
            guard.last_stat_check = Instant::now();
            if let Some((m, ino)) = self.open_pinned_map() {
                let res = m
                    .get(&key, 0)
                    .ok()
                    .map(|v| (v.orig_dport, v.orig_dst_ip_hash));
                guard.map = Some(m);
                guard.inode = Some(ino);
                return res;
            }
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    pub fn lookup(&self, _peer: SocketAddr, _proto: u8) -> Option<(u16, u64)> {
        None
    }
}

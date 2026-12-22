use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Read-only lookup into the pinned eBPF `SHADOW_NAT` map (`/sys/fs/bpf/shade/SHADOW_NAT`)
/// to recover the shadow clone's true original destination port and keyed IP hash
/// (NEVER logs raw destination IPs or L7 payloads).
#[derive(Clone, Debug)]
pub struct ShadowNatLookup {
    pin_path: PathBuf,
}

impl ShadowNatLookup {
    pub fn new(pin_path: PathBuf) -> Self {
        Self { pin_path }
    }

    /// Returns `(orig_dport, orig_dst_ip_hash)` for `(shadow_peer, proto)`.
    #[cfg(target_os = "linux")]
    pub fn lookup(&self, peer: SocketAddr, proto: u8) -> Option<(u16, u64)> {
        use aya::Pod;
        use aya::maps::{HashMap as BpfHashMap, Map, MapData};

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct ShadowNatKey {
            shadow_ip: u32,
            sport: u16,
            proto: u8,
            pad: u8,
        }
        unsafe impl Pod for ShadowNatKey {}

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
        unsafe impl Pod for ShadowNatVal {}

        let IpAddr::V4(v4) = peer.ip() else {
            return None;
        };
        let map_data = MapData::from_pin(&self.pin_path).ok()?;
        let map = Map::HashMap(map_data);
        let bpf_map = BpfHashMap::<_, ShadowNatKey, ShadowNatVal>::try_from(map).ok()?;
        let key = ShadowNatKey {
            shadow_ip: u32::from_ne_bytes(v4.octets()),
            sport: peer.port(),
            proto,
            pad: 0,
        };
        let val = bpf_map.get(&key, 0).ok()?;
        Some((val.orig_dport, val.orig_dst_ip_hash))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn lookup(&self, _peer: SocketAddr, _proto: u8) -> Option<(u16, u64)> {
        None
    }
}

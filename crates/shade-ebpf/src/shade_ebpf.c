// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// shade-ebpf: Zero-Inspection Host Telemetry & Shadow-Only Transparent Sinkhole Redirector
//
// HARD PRIVACY & SAFETY INVARIANTS:
//   - NEVER reads L7 payloads (HTTP, TLS, SSH, Stratum, or DNS QNAME strings).
//   - Parses ONLY L2 Ethernet, L3 IPv4/IPv6 headers, L4 TCP/UDP headers,
//     and the fixed 12-byte DNS header flags/RCODE on UDP/53.
//   - Production VM programs (`shade_tc_ingress`, `shade_tc_egress`) are 100% passive,
//     read-only, and return TCX_NEXT (-1) unconditionally (zero packet edits, fail-open).
//   - Lock-free `BPF_MAP_TYPE_PERCPU_HASH` for IFACE_STATS & KVM_STATS (zero cacheline bouncing).
//   - Per-VM rate-limited `FLOW_SAMPLES` ringbuf eliminates global FLOW_STATS LRU eviction DoS.
//   - `shade_shadow_dnat_ingress` is attached ONLY to `shade.role=shadow` TAPs and redirects
//     quarantined DNS/TCP strictly into the isolated local `shade-sk0` sinkhole veth.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef TCX_NEXT
#define TCX_NEXT (-1)
#endif
#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif
#ifndef BPF_F_PSEUDO_HDR
#define BPF_F_PSEUDO_HDR (1ULL << 4)
#endif
#ifndef BPF_F_MARK_MANGLED_0
#define BPF_F_MARK_MANGLED_0 (1ULL << 5)
#endif

#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// KVM exit codes: Intel VMX (isa == 1) vs AMD SVM (isa != 1)
#define VMX_EXIT_HLT           12
#define VMX_EXIT_IO            30
#define VMX_EXIT_EPT_VIOLATION 48

#define SVM_EXIT_HLT           0x078
#define SVM_EXIT_IDLE_HALT     0x0a6
#define SVM_EXIT_IOIO          0x07b
#define SVM_EXIT_NPF           0x400

// Max flow samples & SYN pulses emitted per VM per second per CPU (prevents masscan noisy-neighbor ringbuf DoS)
#define FLOW_SAMPLE_RATE_CAP_PER_CPU 256
#define SYN_PULSE_RATE_CAP_PER_CPU   64

struct shade_cfg {
    __u64 ip_hash_salt;
    __u32 sinkhole_ipv4;         // network byte order (e.g. 198.18.254.1)
    __u32 sinkhole_veth_ifindex; // host-side veth ifindex (`shade-sk0`), 0 = disabled
    __u16 sinkhole_dns_port;     // host byte order (e.g. 5353)
    __u16 sinkhole_tcp_port;     // host byte order (e.g. 19443)
    __u8  sinkhole_peer_mac[6];  // MAC of `shade-sk1` (where shade-sinkhole listens)
    __u8  sinkhole_host_mac[6];  // MAC of `shade-sk0`
    __u32 enable_shadow_dnat;    // 1 = active transparent DNAT on shadow TAPs only
    __u32 pad;
};

struct iface_stats {
    __u64 egress_bytes;
    __u64 egress_pkts;
    __u64 ingress_bytes;
    __u64 ingress_pkts;
    __u64 egress_pkt_size_sum;
    __u64 egress_pkt_size_sq_sum;
    __u64 tcp_syn;
    __u64 tcp_ack;
    __u64 tcp_rst;
    __u64 dns_queries;
    __u64 dns_nxdomain;
    __u64 headers_observed;
};

struct iface_rl_state {
    __u64 sec_bucket;
    __u32 flow_count;
    __u32 syn_count;
};

struct kvm_stats {
    __u64 total_exits;
    __u64 hlt_exits;
    __u64 io_mmio_exits;
    __u64 ept_npf_exits;
};

// Compact 32-byte per-VM flow sample emitted via rate-limited ringbuf (replaces global FLOW_STATS!)
struct flow_sample {
    __u64 ts_ns;
    __u64 dst_ip_hash;
    __u32 ifindex;
    __u32 pkt_len;
    __u16 dst_port;
    __u8  proto;
    __u8  tcp_flags;
    __u32 pad;
};

// Compact 32-byte L3/L4 event emitted for shadow clone taps (zero payload bytes!)
struct shadow_attempt {
    __u64 ts_ns;
    __u64 dst_ip_hash;
    __u32 ifindex;
    __u16 dst_port;
    __u16 pkt_len;
    __u8  proto;
    __u8  tcp_flags;
    __u8  dns_rcode;
    __u8  is_dns;
    __u32 pad;
};

// Compact 24-byte connection-start timestamp for exact 90s IAT CV calculation
struct syn_pulse {
    __u64 ts_ns;
    __u64 dst_ip_hash;
    __u32 ifindex;
    __u16 dst_port;
    __u16 pad;
};

// Shadow-only transparent NAT state (pinned at /sys/fs/bpf/shade/SHADOW_NAT for shade-sinkhole)
struct shadow_nat_key {
    __u32 shadow_ip; // network byte order
    __u16 sport;     // host byte order
    __u8  proto;
    __u8  pad;
};

struct shadow_nat_val {
    __u32 orig_daddr;         // network byte order
    __u32 shadow_tap_ifindex;
    __u64 orig_dst_ip_hash;
    __u64 ts_ns;
    __u16 orig_dport;         // host byte order
    __u8  shadow_mac[6];
    __u8  gw_mac[6];
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct shade_cfg);
} SHADE_CFG SEC(".maps");

// Lock-free PERCPU maps: zero cross-core cacheline bouncing on packet/KVM hot paths!
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct iface_stats);
} IFACE_STATS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct iface_rl_state);
} IFACE_RL SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32); // tgid (vmm_pid)
    __type(value, struct kvm_stats);
} KVM_STATS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);   // ifindex of active shadow clone tap
    __type(value, __u32); // the clone's assigned IPv4, network byte order
} SHADOW_IFACES SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct shadow_nat_key);
    __type(value, struct shadow_nat_val);
} SHADOW_NAT SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} FLOW_SAMPLES SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} SHADOW_EVENTS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} SYN_PULSES SEC(".maps");

// Minimal 12-byte DNS header (header flags/RCODE/QDCOUNT only — NEVER reads QNAME)
struct dns_hdr_min {
    __be16 id;
    __be16 flags;
    __be16 qdcount;
    __be16 ancount;
    __be16 nscount;
    __be16 arcount;
};

static __always_inline __u64 mix_ip_hash(__u64 a, __u64 b) {
    __u32 k = 0;
    struct shade_cfg *cfg = bpf_map_lookup_elem(&SHADE_CFG, &k);
    __u64 h = cfg ? cfg->ip_hash_salt : 0x9e3779b97f4a7c15ULL;
    h ^= a + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    h ^= b + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

static __always_inline int allow_flow_sample(__u32 ifindex, __u64 now_ns) {
    __u64 sec = now_ns / 1000000000ULL;
    struct iface_rl_state *rl = bpf_map_lookup_elem(&IFACE_RL, &ifindex);
    if (!rl) {
        struct iface_rl_state init = { .sec_bucket = sec, .flow_count = 1, .syn_count = 0 };
        bpf_map_update_elem(&IFACE_RL, &ifindex, &init, BPF_NOEXIST);
        return 1;
    }
    if (rl->sec_bucket != sec) {
        rl->sec_bucket = sec;
        rl->flow_count = 1;
        rl->syn_count = 0;
        return 1;
    }
    if (rl->flow_count >= FLOW_SAMPLE_RATE_CAP_PER_CPU) {
        return 0;
    }
    rl->flow_count += 1;
    return 1;
}

static __always_inline int allow_syn_pulse(__u32 ifindex, __u64 now_ns) {
    __u64 sec = now_ns / 1000000000ULL;
    struct iface_rl_state *rl = bpf_map_lookup_elem(&IFACE_RL, &ifindex);
    if (!rl) {
        struct iface_rl_state init = { .sec_bucket = sec, .flow_count = 0, .syn_count = 1 };
        bpf_map_update_elem(&IFACE_RL, &ifindex, &init, BPF_NOEXIST);
        return 1;
    }
    if (rl->sec_bucket != sec) {
        rl->sec_bucket = sec;
        rl->flow_count = 0;
        rl->syn_count = 1;
        return 1;
    }
    if (rl->syn_count >= SYN_PULSE_RATE_CAP_PER_CPU) {
        return 0;
    }
    rl->syn_count += 1;
    return 1;
}

// Passive, zero-modification L3/L4 header accounting (used for ALL VMs).
static __always_inline int process_packet_passive(struct __sk_buff *skb, int is_vm_egress, int emit_shadow_events) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TCX_NEXT;

    __u16 eth_proto = bpf_ntohs(eth->h_proto);
    __u8 l4_proto = 0;
    __u64 dst_hash = 0;
    __u64 pkt_len = skb->len;
    void *l4 = NULL;

    if (eth_proto == ETH_P_IP) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return TCX_NEXT;
        __u32 ihl = ip->ihl * 4;
        if (ihl < sizeof(*ip))
            return TCX_NEXT;
        l4 = (void *)ip + ihl;
        if (l4 > data_end)
            return TCX_NEXT;
        l4_proto = ip->protocol;
        __u32 ip_addr = is_vm_egress ? ip->daddr : ip->saddr;
        dst_hash = mix_ip_hash((__u64)ip_addr, 4);
    } else if (eth_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end)
            return TCX_NEXT;
        l4 = (void *)(ip6 + 1);
        l4_proto = ip6->nexthdr;
        __u64 hi = 0, lo = 0;
        if (is_vm_egress) {
            hi = ((__u64)ip6->daddr.in6_u.u6_addr32[0] << 32) | ip6->daddr.in6_u.u6_addr32[1];
            lo = ((__u64)ip6->daddr.in6_u.u6_addr32[2] << 32) | ip6->daddr.in6_u.u6_addr32[3];
        } else {
            hi = ((__u64)ip6->saddr.in6_u.u6_addr32[0] << 32) | ip6->saddr.in6_u.u6_addr32[1];
            lo = ((__u64)ip6->saddr.in6_u.u6_addr32[2] << 32) | ip6->saddr.in6_u.u6_addr32[3];
        }
        dst_hash = mix_ip_hash(hi, lo);
    } else {
        return TCX_NEXT;
    }

    __u32 ifindex = skb->ifindex;
    struct iface_stats *st = bpf_map_lookup_elem(&IFACE_STATS, &ifindex);
    if (!st) {
        struct iface_stats zero = {};
        bpf_map_update_elem(&IFACE_STATS, &ifindex, &zero, BPF_NOEXIST);
        st = bpf_map_lookup_elem(&IFACE_STATS, &ifindex);
        if (!st)
            return TCX_NEXT;
    }

    // Lock-free per-CPU increments (zero atomic cacheline contention!)
    st->headers_observed += 1;

    __u64 segs = 1;
    if (pkt_len > 1500) {
        segs = (pkt_len + 1449) / 1450;
    }

    if (is_vm_egress) {
        __u64 seg_len = pkt_len / segs;
        st->egress_bytes += pkt_len;
        st->egress_pkts += segs;
        st->egress_pkt_size_sum += pkt_len;
        st->egress_pkt_size_sq_sum += segs * seg_len * seg_len;
    } else {
        st->ingress_bytes += pkt_len;
        st->ingress_pkts += segs;
    }

    __u16 dport = 0;
    __u8 tcp_flags = 0;
    __u8 is_dns = 0;
    __u8 dns_rcode = 0;

    if (l4_proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return TCX_NEXT;
        dport = bpf_ntohs(tcp->dest);
        if (tcp->syn) tcp_flags |= 0x02;
        if (tcp->ack) tcp_flags |= 0x10;
        if (tcp->rst) tcp_flags |= 0x04;
        if (tcp->fin) tcp_flags |= 0x01;
        if (tcp->psh) tcp_flags |= 0x08;

        if (is_vm_egress && tcp->syn && !tcp->ack) {
            st->tcp_syn += 1;
        }
        if (!is_vm_egress && tcp->syn && tcp->ack) {
            st->tcp_ack += 1;
        }
        if (tcp->rst) {
            st->tcp_rst += 1;
        }
    } else if (l4_proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return TCX_NEXT;
        __u16 sport = bpf_ntohs(udp->source);
        dport = bpf_ntohs(udp->dest);

        // DNS header-only inspection on UDP/53 (flags/RCODE/QDCOUNT only; NEVER reads QNAME)
        if (dport == 53 || sport == 53) {
            struct dns_hdr_min *dns = (void *)(udp + 1);
            if ((void *)(dns + 1) <= data_end) {
                __u16 flags = bpf_ntohs(dns->flags);
                __u8 qr = (flags >> 15) & 1;
                __u8 rcode = flags & 0x0f;
                is_dns = 1;
                dns_rcode = rcode;
                if (is_vm_egress && qr == 0) {
                    st->dns_queries += 1;
                } else if (!is_vm_egress && qr == 1 && rcode == 3) {
                    st->dns_nxdomain += 1;
                }
            }
        }
    } else {
        return TCX_NEXT;
    }

    if (is_vm_egress) {
        __u64 now_ns = bpf_ktime_get_ns();

        // Emit per-VM rate-limited flow sample for isolated userspace per-VM flow accounting
        if (allow_flow_sample(ifindex, now_ns)) {
            struct flow_sample *fs = bpf_ringbuf_reserve(&FLOW_SAMPLES, sizeof(*fs), 0);
            if (fs) {
                fs->ts_ns = now_ns;
                fs->dst_ip_hash = dst_hash;
                fs->ifindex = ifindex;
                fs->pkt_len = (__u32)(pkt_len > 0xffffffffULL ? 0xffffffffULL : pkt_len);
                fs->dst_port = dport;
                fs->proto = l4_proto;
                fs->tcp_flags = tcp_flags;
                fs->pad = 0;
                bpf_ringbuf_submit(fs, 0);
            }
        }

        // Emit per-VM rate-limited SYN pulse for 90s Inter-Arrival Time (IAT) periodicity tracking
        if ((tcp_flags & 0x02) && !(tcp_flags & 0x10) && allow_syn_pulse(ifindex, now_ns)) {
            struct syn_pulse *sp = bpf_ringbuf_reserve(&SYN_PULSES, sizeof(*sp), 0);
            if (sp) {
                sp->ts_ns = now_ns;
                sp->dst_ip_hash = dst_hash;
                sp->ifindex = ifindex;
                sp->dst_port = dport;
                sp->pad = 0;
                bpf_ringbuf_submit(sp, 0);
            }
        }

        // Emit compact 32B attempt header for passive shadow taps (suppressed when transparent DNAT
        // redirects to `shade-sinkhole` so DNS queries & bytes are NEVER double-counted!)
        if (emit_shadow_events) {
            __u32 *is_shadow = bpf_map_lookup_elem(&SHADOW_IFACES, &ifindex);
            if (is_shadow && (((tcp_flags & 0x02) && !(tcp_flags & 0x10)) || is_dns || (l4_proto == IPPROTO_TCP && pkt_len > 60))) {
                struct shadow_attempt *ev = bpf_ringbuf_reserve(&SHADOW_EVENTS, sizeof(*ev), 0);
                if (ev) {
                    ev->ts_ns = now_ns;
                    ev->dst_ip_hash = dst_hash;
                    ev->ifindex = ifindex;
                    ev->dst_port = dport;
                    ev->pkt_len = (__u16)(pkt_len > 65535 ? 65535 : pkt_len);
                    ev->proto = l4_proto;
                    ev->tcp_flags = tcp_flags;
                    ev->dns_rcode = dns_rcode;
                    ev->is_dns = is_dns;
                    ev->pad = 0;
                    bpf_ringbuf_submit(ev, 0);
                }
            }
        }
    }

    return TCX_NEXT;
}

// =========================================================================
// PRODUCTION VM HOOKS (100% PASSIVE, READ-ONLY, UNCONDITIONAL TCX_NEXT)
// =========================================================================

// On a VM TAP device, TC ingress = packets transmitted BY the guest VM (VM egress).
SEC("classifier")
int shade_tc_ingress(struct __sk_buff *skb) {
    return process_packet_passive(skb, 1, 1);
}

// On a VM TAP device, TC egress = packets delivered TO the guest VM (VM ingress).
SEC("classifier")
int shade_tc_egress(struct __sk_buff *skb) {
    return process_packet_passive(skb, 0, 0);
}

// =========================================================================
// SHADOW-ONLY TRANSPARENT SINKHOLE DNAT / RETURN REDIRECTOR
// Attached ONLY to `shade.role=shadow` TAPs! NEVER attached to production VMs.
// If shade-agent dies, Virtax `at_the_machine` remains fail-closed
// (`Allow(198.18.254.1/32), Deny(0.0.0.0/0)`).
// =========================================================================

SEC("classifier")
int shade_shadow_dnat_ingress(struct __sk_buff *skb) {
    // 1. Run standard passive L3/L4 accounting WITHOUT emitting SHADOW_EVENTS
    //    (transparent `shade-sinkhole` emits exact DNS/handshake/byte events — zero double-counting!)
    process_packet_passive(skb, 1, 0);

    __u32 k0 = 0;
    struct shade_cfg *cfg = bpf_map_lookup_elem(&SHADE_CFG, &k0);
    if (!cfg || !cfg->enable_shadow_dnat || cfg->sinkhole_veth_ifindex == 0 || cfg->sinkhole_ipv4 == 0)
        return TCX_NEXT;

    // Copy config scalars & MACs onto the stack before any helper calls (verifier-safe)
    __u32 new_daddr = cfg->sinkhole_ipv4;
    __u32 target_veth = cfg->sinkhole_veth_ifindex;
    __u16 sink_dns_port = cfg->sinkhole_dns_port;
    __u16 sink_tcp_port = cfg->sinkhole_tcp_port;
    __u8 peer_mac[6];
    __u8 host_mac[6];
    __builtin_memcpy(peer_mac, cfg->sinkhole_peer_mac, 6);
    __builtin_memcpy(host_mac, cfg->sinkhole_host_mac, 6);

    // Double-check this TAP is explicitly registered as a shadow clone
    __u32 ifindex = skb->ifindex;
    __u32 *assigned_ip = bpf_map_lookup_elem(&SHADOW_IFACES, &ifindex);
    if (!assigned_ip)
        return TCX_NEXT;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TCX_NEXT;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return TCX_NEXT;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TCX_NEXT;
    __u32 ihl = ip->ihl * 4;
    if (ihl != 20)
        return TCX_NEXT; // Standard 20-byte IPv4 header

    // The redirect below skips Virtax's own TAP filter, and shade-sinkhole attributes events by source
    // IP. Without this check a clone could plant abuse evidence on another tenant's clone.
    if (ip->saddr != *assigned_ip)
        return TC_ACT_SHOT;

    __u8 proto = ip->protocol;
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
        return TCX_NEXT;

    __u32 orig_saddr = ip->saddr;
    __u32 orig_daddr = ip->daddr;
    __u16 sport = 0, orig_dport = 0;
    __u16 target_dport_host = 0;
    __u16 udp_check = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + 20;
        if ((void *)(tcp + 1) > data_end)
            return TCX_NEXT;
        sport = bpf_ntohs(tcp->source);
        orig_dport = bpf_ntohs(tcp->dest);
        target_dport_host = (orig_dport == 53) ? sink_dns_port : sink_tcp_port;
    } else {
        struct udphdr *udp = (void *)ip + 20;
        if ((void *)(udp + 1) > data_end)
            return TCX_NEXT;
        sport = bpf_ntohs(udp->source);
        orig_dport = bpf_ntohs(udp->dest);
        udp_check = udp->check;
        // Only transparently answer DNS on UDP/53; non-DNS UDP falls through to Virtax deny-all
        if (orig_dport != 53)
            return TCX_NEXT;
        target_dport_host = sink_dns_port;
    }

    if (target_dport_host == 0)
        return TCX_NEXT;

    // Save NAT mapping so shade-sinkhole & shade_sinkhole_return know exact original dest
    struct shadow_nat_key nk = {
        .shadow_ip = orig_saddr,
        .sport = sport,
        .proto = proto,
        .pad = 0,
    };
    struct shadow_nat_val nv = {
        .orig_daddr = orig_daddr,
        .shadow_tap_ifindex = ifindex,
        .orig_dst_ip_hash = mix_ip_hash((__u64)orig_daddr, 4),
        .ts_ns = bpf_ktime_get_ns(),
        .orig_dport = orig_dport,
        .pad = 0,
    };
    __builtin_memcpy(nv.shadow_mac, eth->h_source, 6);
    __builtin_memcpy(nv.gw_mac, eth->h_dest, 6);
    bpf_map_update_elem(&SHADOW_NAT, &nk, &nv, BPF_ANY);

    __be16 old_dport_be = bpf_htons(orig_dport);
    __be16 new_dport_be = bpf_htons(target_dport_host);

    // Rewrite Ethernet MACs from stack buffers to deliver cleanly into shade-sk1 (`PACKET_HOST`)
    if (bpf_skb_store_bytes(skb, 0, peer_mac, 6, 0) < 0)
        return TCX_NEXT;
    if (bpf_skb_store_bytes(skb, 6, host_mac, 6, 0) < 0)
        return TCX_NEXT;

    // Rewrite IPv4 dst addr + L3/L4 checksums using fixed IPv4 (20B) header offsets
    __u32 ip_csum_off = 14 + 10;  // eth(14) + ip.check(10)
    __u32 ip_daddr_off = 14 + 16; // eth(14) + ip.daddr(16)
    __u32 l4_dport_off = 34 + 2;  // eth(14) + ip(20) + tcp/udp.dest(2)
    __u32 l4_csum_off = (proto == IPPROTO_TCP) ? (34 + 16) : (34 + 6);

    if (bpf_l3_csum_replace(skb, ip_csum_off, orig_daddr, new_daddr, sizeof(new_daddr)) < 0)
        return TCX_NEXT;
    // RFC 768: IPv4 UDP checksum 0 means "unused" — never mangle a 0 checksum into a bogus value!
    int update_l4_csum = (proto == IPPROTO_TCP) || (udp_check != 0);
    __u64 l4_pseudo_flags = BPF_F_PSEUDO_HDR | sizeof(new_daddr) | ((proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0);
    __u64 l4_port_flags = sizeof(new_dport_be) | ((proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0);
    if (update_l4_csum) {
        if (bpf_l4_csum_replace(skb, l4_csum_off, orig_daddr, new_daddr, l4_pseudo_flags) < 0)
            return TCX_NEXT;
    }
    if (bpf_skb_store_bytes(skb, ip_daddr_off, &new_daddr, sizeof(new_daddr), 0) < 0)
        return TCX_NEXT;

    if (old_dport_be != new_dport_be) {
        if (update_l4_csum) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_dport_be, new_dport_be, l4_port_flags) < 0)
                return TCX_NEXT;
        }
        if (bpf_skb_store_bytes(skb, l4_dport_off, &new_dport_be, sizeof(new_dport_be), 0) < 0)
            return TCX_NEXT;
    }

    // Redirect strictly into the isolated host sinkhole veth (`shade-sk0` -> `shade-sk1`)
    return bpf_redirect(target_veth, 0);
}

// Attached ONLY to shadow clone TAP TCX Egress: reverse-NATs replies from `shade-sinkhole`
// back to the original destination IP/port before the packet enters the shadow guest VM!
SEC("classifier")
int shade_shadow_dnat_egress(struct __sk_buff *skb) {
    __u32 k0 = 0;
    struct shade_cfg *cfg = bpf_map_lookup_elem(&SHADE_CFG, &k0);
    if (!cfg || !cfg->enable_shadow_dnat || cfg->sinkhole_ipv4 == 0)
        return process_packet_passive(skb, 0, 0);

    __u32 sink_ip = cfg->sinkhole_ipv4;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return process_packet_passive(skb, 0, 0);
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return process_packet_passive(skb, 0, 0);

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return process_packet_passive(skb, 0, 0);
    if (ip->ihl * 4 != 20)
        return process_packet_passive(skb, 0, 0);

    __u8 proto = ip->protocol;
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
        return process_packet_passive(skb, 0, 0);
    if (ip->saddr != sink_ip)
        return process_packet_passive(skb, 0, 0);

    __u32 shadow_ip = ip->daddr;
    __u16 sink_sport = 0, shadow_dport = 0;
    __u16 udp_check = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + 20;
        if ((void *)(tcp + 1) > data_end)
            return process_packet_passive(skb, 0, 0);
        sink_sport = bpf_ntohs(tcp->source);
        shadow_dport = bpf_ntohs(tcp->dest);
    } else {
        struct udphdr *udp = (void *)ip + 20;
        if ((void *)(udp + 1) > data_end)
            return process_packet_passive(skb, 0, 0);
        sink_sport = bpf_ntohs(udp->source);
        shadow_dport = bpf_ntohs(udp->dest);
        udp_check = udp->check;
    }

    struct shadow_nat_key nk = {
        .shadow_ip = shadow_ip,
        .sport = shadow_dport,
        .proto = proto,
        .pad = 0,
    };
    struct shadow_nat_val *nv = bpf_map_lookup_elem(&SHADOW_NAT, &nk);
    if (!nv)
        return process_packet_passive(skb, 0, 0);

    __u32 old_saddr = sink_ip;
    __u32 new_saddr = nv->orig_daddr;
    __be16 old_sport_be = bpf_htons(sink_sport);
    __be16 new_sport_be = bpf_htons(nv->orig_dport);

    __u32 ip_csum_off = 14 + 10;  // eth(14) + ip.check(10)
    __u32 ip_saddr_off = 14 + 12; // eth(14) + ip.saddr(12)
    __u32 l4_sport_off = 34;      // eth(14) + ip(20) + tcp/udp.source(0)
    __u32 l4_csum_off = (proto == IPPROTO_TCP) ? (34 + 16) : (34 + 6);

    if (bpf_l3_csum_replace(skb, ip_csum_off, old_saddr, new_saddr, sizeof(new_saddr)) < 0)
        return TCX_NEXT;
    int update_l4_csum = (proto == IPPROTO_TCP) || (udp_check != 0);
    __u64 l4_pseudo_flags = BPF_F_PSEUDO_HDR | sizeof(new_saddr) | ((proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0);
    __u64 l4_port_flags = sizeof(new_sport_be) | ((proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0);
    if (update_l4_csum) {
        if (bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, l4_pseudo_flags) < 0)
            return TCX_NEXT;
    }
    if (bpf_skb_store_bytes(skb, ip_saddr_off, &new_saddr, sizeof(new_saddr), 0) < 0)
        return TCX_NEXT;

    if (old_sport_be != new_sport_be) {
        if (update_l4_csum) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_sport_be, new_sport_be, l4_port_flags) < 0)
                return TCX_NEXT;
        }
        if (bpf_skb_store_bytes(skb, l4_sport_off, &new_sport_be, sizeof(new_sport_be), 0) < 0)
            return TCX_NEXT;
    }

    return process_packet_passive(skb, 0, 0);
}

// =========================================================================
// LOCK-FREE PERCPU KVM TRACEPOINTS (x86_64 VMX/SVM + ARM64 Safe Fallback)
// =========================================================================

#if defined(__TARGET_ARCH_x86)
struct kvm_exit_tp_args {
    __u64 common_header;
    __u32 exit_reason;
    __u32 pad0;
    __u64 guest_rip;
    __u32 isa; // 1 = VMX, 2 = SVM
};

SEC("tracepoint/kvm/kvm_exit")
int shade_kvm_exit(struct kvm_exit_tp_args *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;

    ks->total_exits += 1;

    __u32 reason = ctx->exit_reason;
    __u32 isa = ctx->isa;

    if (isa == 1) {
        __u32 basic = reason & 0xffff;
        if (basic == VMX_EXIT_HLT) {
            ks->hlt_exits += 1;
        } else if (basic == VMX_EXIT_IO) {
            ks->io_mmio_exits += 1;
        } else if (basic == VMX_EXIT_EPT_VIOLATION) {
            ks->ept_npf_exits += 1;
        }
    } else {
        if (reason == SVM_EXIT_HLT || reason == SVM_EXIT_IDLE_HALT) {
            ks->hlt_exits += 1;
        } else if (reason == SVM_EXIT_IOIO) {
            ks->io_mmio_exits += 1;
        } else if (reason == SVM_EXIT_NPF) {
            ks->ept_npf_exits += 1;
        }
    }

    return 0;
}
#else
// Non-x86 (e.g. aarch64): tracepoint/kvm/kvm_exit uses a different layout (esr_ec/vcpu_pc).
// Count total_exits safely without reading x86-only struct offsets.
SEC("tracepoint/kvm/kvm_exit")
int shade_kvm_exit(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    ks->total_exits += 1;
    return 0;
}
#endif

SEC("tracepoint/kvm/kvm_mmio")
int shade_kvm_mmio(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    ks->io_mmio_exits += 1;
    return 0;
}

SEC("tracepoint/kvm/kvm_pio")
int shade_kvm_pio(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    ks->io_mmio_exits += 1;
    return 0;
}

SEC("tracepoint/kvm/kvm_fast_mmio")
int shade_kvm_fast_mmio(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    ks->io_mmio_exits += 1;
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

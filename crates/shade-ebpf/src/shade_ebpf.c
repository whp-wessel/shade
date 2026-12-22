// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// shade-ebpf: Passive, Zero-Inspection Host Telemetry Programs
//
// HARD PRIVACY INVARIANTS:
//   - NEVER reads L7 payloads (HTTP, TLS, SSH, Stratum, or DNS QNAME strings).
//   - Parses ONLY L2 Ethernet, L3 IPv4/IPv6 headers, L4 TCP/UDP headers,
//     and the fixed 12-byte DNS header flags/RCODE on UDP/53.
//   - Always returns TCX_NEXT (-1) unconditionally (100% passive, fail-open).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef TCX_NEXT
#define TCX_NEXT (-1)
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

struct shade_cfg {
    __u64 ip_hash_salt;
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

struct flow_key {
    __u32 ifindex;
    __u16 dst_port;
    __u8  proto;
    __u8  pad;
    __u64 dst_ip_hash;
};

struct flow_val {
    __u64 first_seen_ns;
    __u64 last_seen_ns;
    __u64 bytes;
    __u64 pkts;
    __u32 syn_count;
    __u32 rst_count;
};

struct kvm_stats {
    __u64 total_exits;
    __u64 hlt_exits;
    __u64 io_mmio_exits;
    __u64 ept_npf_exits;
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

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct shade_cfg);
} SHADE_CFG SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct iface_stats);
} IFACE_STATS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} FLOW_STATS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32); // tgid (vmm_pid)
    __type(value, struct kvm_stats);
} KVM_STATS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32); // ifindex of active shadow clone tap
    __type(value, __u8);
} SHADOW_IFACES SEC(".maps");

// Compact 24-byte connection-start timestamp for exact 60s IAT CV calculation (zero payloads)
struct syn_pulse {
    __u64 ts_ns;
    __u64 dst_ip_hash;
    __u32 ifindex;
    __u16 dst_port;
    __u16 pad;
};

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

static __always_inline int process_packet(struct __sk_buff *skb, int is_vm_egress) {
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

    __sync_fetch_and_add(&st->headers_observed, 1);

    if (is_vm_egress) {
        // Normalize virtio-net GSO/TSO super-packets (> 1500B MTU) into wire-equivalent
        // MTU segments so packet size mean/stddev and PPS match wire-level public PCAPs 1:1.
        __u64 segs = 1;
        if (pkt_len > 1500) {
            segs = (pkt_len + 1449) / 1450;
        }
        __u64 seg_len = pkt_len / segs;
        __sync_fetch_and_add(&st->egress_bytes, pkt_len);
        __sync_fetch_and_add(&st->egress_pkts, segs);
        __sync_fetch_and_add(&st->egress_pkt_size_sum, pkt_len);
        __sync_fetch_and_add(&st->egress_pkt_size_sq_sum, segs * seg_len * seg_len);
    } else {
        __u64 segs = 1;
        if (pkt_len > 1500) {
            segs = (pkt_len + 1449) / 1450;
        }
        __sync_fetch_and_add(&st->ingress_bytes, pkt_len);
        __sync_fetch_and_add(&st->ingress_pkts, segs);
    }

    __u16 sport = 0, dport = 0;
    __u8 tcp_flags = 0;
    __u8 is_dns = 0;
    __u8 dns_rcode = 0;

    if (l4_proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return TCX_NEXT;
        sport = bpf_ntohs(tcp->source);
        dport = bpf_ntohs(tcp->dest);
        if (tcp->syn) tcp_flags |= 0x02;
        if (tcp->ack) tcp_flags |= 0x10;
        if (tcp->rst) tcp_flags |= 0x04;
        if (tcp->fin) tcp_flags |= 0x01;
        if (tcp->psh) tcp_flags |= 0x08;

        if (is_vm_egress && tcp->syn && !tcp->ack) {
            __sync_fetch_and_add(&st->tcp_syn, 1);
        }
        if (!is_vm_egress && tcp->syn && tcp->ack) {
            __sync_fetch_and_add(&st->tcp_ack, 1);
        }
        if (tcp->rst) {
            __sync_fetch_and_add(&st->tcp_rst, 1);
        }
    } else if (l4_proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return TCX_NEXT;
        sport = bpf_ntohs(udp->source);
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
                    __sync_fetch_and_add(&st->dns_queries, 1);
                } else if (!is_vm_egress && qr == 1 && rcode == 3) {
                    __sync_fetch_and_add(&st->dns_nxdomain, 1);
                }
            }
        }
    } else {
        return TCX_NEXT;
    }

    // Track per-flow metadata on VM egress packets
    if (is_vm_egress) {
        __u64 now_ns = bpf_ktime_get_ns();
        struct flow_key fk = {
            .ifindex = ifindex,
            .dst_port = dport,
            .proto = l4_proto,
            .pad = 0,
            .dst_ip_hash = dst_hash,
        };
        struct flow_val *fv = bpf_map_lookup_elem(&FLOW_STATS, &fk);
        if (!fv) {
            struct flow_val nv = {
                .first_seen_ns = now_ns,
                .last_seen_ns = now_ns,
                .bytes = pkt_len,
                .pkts = 1,
                .syn_count = ((tcp_flags & 0x02) && !(tcp_flags & 0x10)) ? 1 : 0,
                .rst_count = (tcp_flags & 0x04) ? 1 : 0,
            };
            bpf_map_update_elem(&FLOW_STATS, &fk, &nv, BPF_ANY);
        } else {
            fv->last_seen_ns = now_ns;
            __sync_fetch_and_add(&fv->bytes, pkt_len);
            __sync_fetch_and_add(&fv->pkts, 1);
            if ((tcp_flags & 0x02) && !(tcp_flags & 0x10))
                __sync_fetch_and_add(&fv->syn_count, 1);
            if (tcp_flags & 0x04)
                __sync_fetch_and_add(&fv->rst_count, 1);
        }

        // Emit SYN pulse for 60s Inter-Arrival Time (IAT) periodicity tracking (C2 beacon detection)
        if ((tcp_flags & 0x02) && !(tcp_flags & 0x10)) {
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

        // If this tap belongs to a quarantined shadow clone, emit compact 32B attempt header
        // (captures outbound SYNs, DNS queries, and reconnect attempts BEFORE Virtax drops them!)
        __u8 *is_shadow = bpf_map_lookup_elem(&SHADOW_IFACES, &ifindex);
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

    return TCX_NEXT;
}

// On a VM TAP device, TC ingress = packets transmitted BY the guest VM (VM egress).
SEC("classifier")
int shade_tc_ingress(struct __sk_buff *skb) {
    return process_packet(skb, 1);
}

// On a VM TAP device, TC egress = packets delivered TO the guest VM (VM ingress).
SEC("classifier")
int shade_tc_egress(struct __sk_buff *skb) {
    return process_packet(skb, 0);
}

// Minimal layout matching /sys/kernel/tracing/events/kvm/kvm_exit/format
struct kvm_exit_tp_args {
    __u64 common_header; // 8 bytes
    __u32 exit_reason;   // offset 8
    __u32 pad0;          // offset 12
    __u64 guest_rip;     // offset 16
    __u32 isa;           // offset 24 (1 = VMX, 2 = SVM)
};

SEC("tracepoint/kvm/kvm_exit")
int shade_kvm_exit(struct kvm_exit_tp_args *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;

    __sync_fetch_and_add(&ks->total_exits, 1);

    __u32 reason = ctx->exit_reason;
    __u32 isa = ctx->isa;

    if (isa == 1) {
        // Intel VMX
        __u32 basic = reason & 0xffff;
        if (basic == VMX_EXIT_HLT) {
            __sync_fetch_and_add(&ks->hlt_exits, 1);
        } else if (basic == VMX_EXIT_IO) {
            __sync_fetch_and_add(&ks->io_mmio_exits, 1);
        } else if (basic == VMX_EXIT_EPT_VIOLATION) {
            __sync_fetch_and_add(&ks->ept_npf_exits, 1);
        }
    } else {
        // AMD SVM
        if (reason == SVM_EXIT_HLT || reason == SVM_EXIT_IDLE_HALT) {
            __sync_fetch_and_add(&ks->hlt_exits, 1);
        } else if (reason == SVM_EXIT_IOIO) {
            __sync_fetch_and_add(&ks->io_mmio_exits, 1);
        } else if (reason == SVM_EXIT_NPF) {
            __sync_fetch_and_add(&ks->ept_npf_exits, 1);
        }
    }

    return 0;
}

SEC("tracepoint/kvm/kvm_mmio")
int shade_kvm_mmio(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    __sync_fetch_and_add(&ks->io_mmio_exits, 1);
    return 0;
}

SEC("tracepoint/kvm/kvm_pio")
int shade_kvm_pio(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    __sync_fetch_and_add(&ks->io_mmio_exits, 1);
    return 0;
}

SEC("tracepoint/kvm/kvm_fast_mmio")
int shade_kvm_fast_mmio(void *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct kvm_stats *ks = bpf_map_lookup_elem(&KVM_STATS, &tgid);
    if (!ks)
        return 0;
    __sync_fetch_and_add(&ks->io_mmio_exits, 1);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

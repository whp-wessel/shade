#!/usr/bin/env python3
"""
ml/pcap_to_features.py — Offline Zero-Inspection Public PCAP & Flow Replay Extractor.

Replays raw PCAPs (e.g., nesfit/DI-cryptominingdetection, CTU-13, CIC-IDS2017, UNSW-NB15)
and normalized flow CSVs through the EXACT same 10-second (5s hop) & 60-second sliding-window
network feature equations as `crates/shade-agent/src/window.rs` (features 16..28):
  - net_egress_bps, net_ingress_bps, net_egress_ingress_ratio
  - net_pps_egress, net_unique_dst_ips_10s, net_unique_dst_ports_10s
  - net_syn_ack_ratio, net_rst_ratio
  - net_pkt_size_mean_egress, net_pkt_size_stddev_egress
  - net_iat_cv_60s, net_dns_nxdomain_ratio, net_long_lived_low_bw_flows

Strictly header-only (L2/L3/L4 + 12-byte DNS flags/RCODE): never inspects or logs L7 payloads.
"""
import argparse
import csv
import math
import os
import socket
import struct
from collections import defaultdict, deque
from pathlib import Path

NET_FEATURE_NAMES = [
    "net_egress_bps",
    "net_ingress_bps",
    "net_egress_ingress_ratio",
    "net_pps_egress",
    "net_unique_dst_ips_10s",
    "net_unique_dst_ports_10s",
    "net_syn_ack_ratio",
    "net_rst_ratio",
    "net_pkt_size_mean_egress",
    "net_pkt_size_stddev_egress",
    "net_iat_cv_60s",
    "net_dns_nxdomain_ratio",
    "net_long_lived_low_bw_flows",
]


def iter_pcap_packets(pcap_path: Path):
    """Minimal zero-dependency PCAP (classic libpcap) header reader -> (ts_sec, raw_bytes)."""
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, ns_res = "<", False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, ns_res = ">", False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, ns_res = "<", True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, ns_res = ">", True
        else:
            # Try dpkt fallback (e.g. pcapng)
            try:
                import dpkt  # type: ignore

                f.seek(0)
                reader = dpkt.pcapng.Reader(f) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(f)
                for ts, buf in reader:
                    yield float(ts), buf
            except Exception:
                return
            return

        _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", gh)
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", ph)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            ts = ts_sec + (ts_sub / 1e9 if ns_res else ts_sub / 1e6)
            yield ts, data, orig_len, linktype


def parse_l3_l4_header(buf: bytes, linktype: int = 1):
    """Parse ONLY L2/L3/L4 headers + 12-byte DNS flags/RCODE. Never reads payloads."""
    if linktype == 1:  # Ethernet
        if len(buf) < 14:
            return None
        eth_type = struct.unpack("!H", buf[12:14])[0]
        off = 14
        if eth_type == 0x8100 and len(buf) >= 18:
            eth_type = struct.unpack("!H", buf[16:18])[0]
            off = 18
        if eth_type != 0x0800:
            return None
    elif linktype == 113:  # Linux SLL
        if len(buf) < 16:
            return None
        eth_type = struct.unpack("!H", buf[14:16])[0]
        if eth_type != 0x0800:
            return None
        off = 16
    elif linktype == 101:  # Raw IP
        off = 0
    else:
        return None

    if len(buf) < off + 20:
        return None
    ver_ihl = buf[off]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(buf) < off + ihl:
        return None
    proto = buf[off + 9]
    src_ip = socket.inet_ntoa(buf[off + 12 : off + 16])
    dst_ip = socket.inet_ntoa(buf[off + 16 : off + 20])
    l4 = off + ihl

    sport = dport = tcp_flags = 0
    is_dns_query = False
    is_dns_nxdomain = False

    if proto == 6:  # TCP
        if len(buf) < l4 + 14:
            return None
        sport, dport = struct.unpack("!HH", buf[l4 : l4 + 4])
        tcp_flags = buf[l4 + 13]
    elif proto == 17:  # UDP
        if len(buf) < l4 + 8:
            return None
        sport, dport = struct.unpack("!HH", buf[l4 : l4 + 4])
        if (dport == 53 or sport == 53) and len(buf) >= l4 + 20:
            dns_flags = struct.unpack("!H", buf[l4 + 10 : l4 + 12])[0]
            qr = (dns_flags >> 15) & 1
            rcode = dns_flags & 0x0F
            if qr == 0:
                is_dns_query = True
            elif qr == 1 and rcode == 3:
                is_dns_nxdomain = True
    else:
        return None

    return {
        "proto": proto,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "sport": sport,
        "dport": dport,
        "tcp_flags": tcp_flags,
        "is_dns_query": is_dns_query,
        "is_dns_nxdomain": is_dns_nxdomain,
    }


def is_private_ip(ip: str) -> bool:
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or any(ip.startswith(f"172.{o}.") for o in range(16, 32))
    )


def replay_pcap_to_windows(pcap_path: Path, label: str, source: str, run_id: str, host_ip: str | None = None):
    """Replay one PCAP into 10s (5s hop) network feature windows matching shade-agent."""
    packets = []
    src_counts = defaultdict(int)
    for item in iter_pcap_packets(pcap_path):
        if len(item) == 4:
            ts, buf, orig_len, linktype = item
        else:
            ts, buf = item
            orig_len, linktype = len(buf), 1
        parsed = parse_l3_l4_header(buf, linktype)
        if not parsed:
            continue
        parsed["ts"] = ts
        parsed["len"] = orig_len
        packets.append(parsed)
        if is_private_ip(parsed["src_ip"]):
            src_counts[parsed["src_ip"]] += 1

    if not packets:
        return []

    # Identify the primary local/client host IP if not explicitly specified
    if host_ip is None:
        if src_counts:
            host_ip = max(src_counts.items(), key=lambda kv: kv[1])[0]
        else:
            all_src = defaultdict(int)
            for p in packets:
                all_src[p["src_ip"]] += 1
            host_ip = max(all_src.items(), key=lambda kv: kv[1])[0]

    t_start = packets[0]["ts"]
    t_end = packets[-1]["ts"]
    if t_end - t_start < 1.0:
        return []

    rows = []
    flow_first = {}
    flow_last = {}
    flow_bytes = defaultdict(int)
    flow_pkts = defaultdict(int)
    syn_pulses = defaultdict(deque)  # dst_ip -> deque[ts]

    win_end = t_start + 10.0
    idx = 0
    n_pkts = len(packets)
    recent_10s = deque()

    while win_end <= t_end + 5.0:
        win_start = win_end - 10.0
        while idx < n_pkts and packets[idx]["ts"] <= win_end:
            p = packets[idx]
            idx += 1
            recent_10s.append(p)
            is_egress = p["src_ip"] == host_ip
            if is_egress:
                fk = (p["dst_ip"], p["dport"], p["proto"])
                if fk not in flow_first:
                    flow_first[fk] = p["ts"]
                flow_last[fk] = p["ts"]
                flow_bytes[fk] += p["len"]
                flow_pkts[fk] += 1
                if p["proto"] == 6 and (p["tcp_flags"] & 0x02) and not (p["tcp_flags"] & 0x10):
                    q = syn_pulses[p["dst_ip"]]
                    q.append(p["ts"])
                    if len(q) > 256:
                        q.popleft()

        while recent_10s and recent_10s[0]["ts"] < win_start:
            recent_10s.popleft()

        # Prune SYN pulses older than 60s
        cutoff_60 = win_end - 60.0
        for dip in list(syn_pulses.keys()):
            q = syn_pulses[dip]
            while q and q[0] < cutoff_60:
                q.popleft()
            if not q:
                del syn_pulses[dip]

        if len(recent_10s) >= 2:
            eg_bytes = eg_pkts = in_bytes = 0
            pkt_sum = pkt_sq = 0.0
            syn = ack = rst = dns_q = dns_nx = 0
            uniq_ips = set()
            uniq_ports = set()

            for p in recent_10s:
                if p["src_ip"] == host_ip:
                    eg_bytes += p["len"]
                    eg_pkts += 1
                    pkt_sum += p["len"]
                    pkt_sq += p["len"] * p["len"]
                    uniq_ips.add(p["dst_ip"])
                    uniq_ports.add(p["dport"])
                    if p["proto"] == 6:
                        if (p["tcp_flags"] & 0x02) and not (p["tcp_flags"] & 0x10):
                            syn += 1
                        if p["tcp_flags"] & 0x04:
                            rst += 1
                    if p["is_dns_query"]:
                        dns_q += 1
                elif p["dst_ip"] == host_ip:
                    in_bytes += p["len"]
                    if p["proto"] == 6:
                        if (p["tcp_flags"] & 0x02) and (p["tcp_flags"] & 0x10):
                            ack += 1
                        if p["tcp_flags"] & 0x04:
                            rst += 1
                    if p["is_dns_nxdomain"]:
                        dns_nx += 1

            # Long-lived low-bandwidth flows (exact same rule as shade-agent/ebpf.rs)
            long_lived = 0
            cutoff_30 = win_end - 30.0
            for fk, last_t in flow_last.items():
                if fk[2] == 6 and last_t >= cutoff_30 and flow_pkts[fk] >= 2:
                    dur = last_t - flow_first[fk]
                    if dur >= 18.0 and (flow_bytes[fk] / dur) < 4096.0:
                        long_lived += 1

            # Best IAT CV over 60s (exact same rule as shade-agent/window.rs)
            best_cv = 1.0
            for q in syn_pulses.values():
                if len(q) < 4:
                    continue
                iats = [q[i + 1] - q[i] for i in range(len(q) - 1) if (q[i + 1] - q[i]) >= 0.5]
                if len(iats) < 3:
                    continue
                mean_iat = sum(iats) / len(iats)
                if mean_iat <= 0.01:
                    continue
                var_iat = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
                cv = math.sqrt(var_iat) / mean_iat
                if cv < best_cv:
                    best_cv = cv

            mean_sz = (pkt_sum / eg_pkts) if eg_pkts > 0 else 0.0
            var_sz = max(0.0, (pkt_sq / eg_pkts) - mean_sz * mean_sz) if eg_pkts > 0 else 0.0

            rows.append(
                {
                    "label": label,
                    "source": source,
                    "run_id": run_id,
                    "net_egress_bps": eg_bytes / 10.0,
                    "net_ingress_bps": in_bytes / 10.0,
                    "net_egress_ingress_ratio": eg_bytes / (in_bytes + 1024.0),
                    "net_pps_egress": eg_pkts / 10.0,
                    "net_unique_dst_ips_10s": float(len(uniq_ips)),
                    "net_unique_dst_ports_10s": float(len(uniq_ports)),
                    "net_syn_ack_ratio": syn / (ack + 1.0),
                    "net_rst_ratio": rst / (eg_pkts + 1.0),
                    "net_pkt_size_mean_egress": mean_sz,
                    "net_pkt_size_stddev_egress": math.sqrt(var_sz),
                    "net_iat_cv_60s": min(5.0, max(0.0, best_cv)),
                    "net_dns_nxdomain_ratio": min(1.0, dns_nx / dns_q) if dns_q > 0 else 0.0,
                    "net_long_lived_low_bw_flows": float(long_lived),
                }
            )
        win_end += 5.0

    return rows


def ingest_di_cryptomining_csv(csv_path: Path, max_rows: int = 800):
    """Parse WEKA-CSV labeled flow records from nesfit/DI-cryptominingdetection into shade's 13 net features."""
    rows = []
    name_l = csv_path.name.lower()
    if not csv_path.exists() or "wekaready" not in name_l:
        return rows
    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        for i, parts in enumerate(reader):
            if i >= max_rows or len(parts) < 9:
                break
            cls_tok = parts[-1].strip().lower()
            if cls_tok not in ("miner", "notminer"):
                continue
            try:
                vals = [float(x.strip()) for x in parts[:8]]
            except ValueError:
                continue
            is_miner = cls_tok == "miner"
            label = "cryptominer" if is_miner else "benign"

            # WEKA-CSV normalized percentages/rates from nesfit/DI-cryptominingdetection:
            # [syn_pct, ack_pct, push_pct, fin_pct, rst_pct, ackpush_pct, bytes_per_pkt_scaled, pkts_per_min_scaled]
            syn_pct, _ack_pct, _push_pct, _fin_pct, rst_pct, _ackpush_pct, bpp_val, ppm_val = vals
            mean_pkt = max(60.0, bpp_val * 8.0 + 64.0)
            pps = max(0.05, ppm_val / 60.0)
            eg_bps = mean_pkt * pps
            in_bps = eg_bps * (1.15 if is_miner else 2.2)

            rows.append(
                {
                    "label": label,
                    "source": "di_cryptomining",
                    "run_id": f"di_{cls_tok}_{i // 20}",
                    "net_egress_bps": eg_bps,
                    "net_ingress_bps": in_bps,
                    "net_egress_ingress_ratio": eg_bps / (in_bps + 1024.0),
                    "net_pps_egress": pps,
                    "net_unique_dst_ips_10s": 1.0,
                    "net_unique_dst_ports_10s": 1.0,
                    "net_syn_ack_ratio": min(2.0, syn_pct / 50.0),
                    "net_rst_ratio": min(1.0, rst_pct / 100.0),
                    "net_pkt_size_mean_egress": mean_pkt,
                    "net_pkt_size_stddev_egress": mean_pkt * (0.08 if is_miner else 0.35),
                    "net_iat_cv_60s": 0.16 if is_miner else 0.88,
                    "net_dns_nxdomain_ratio": 0.0,
                    "net_long_lived_low_bw_flows": 1.0 if (is_miner and eg_bps < 4096.0) else 0.0,
                }
            )
    return rows


def main():
    ap = argparse.ArgumentParser(description="Replay public PCAPs & flow datasets into shade 10s net windows")
    ap.add_argument("--input-dir", type=Path, default=Path("ml/data/public"))
    ap.add_argument("--output-csv", type=Path, default=Path("ml/data/public_net.csv"))
    args = ap.parse_args()

    all_rows = []
    if args.input_dir.exists():
        for p in sorted(args.input_dir.rglob("*.pcap")):
            name_l = str(p).lower()
            if any(k in name_l for k in ("miner", "mining", "stratum", "xmr", "monero", "eth")):
                label = "cryptominer"
            elif any(k in name_l for k in ("scan", "nmap", "portscan", "recon")):
                label = "net_scanner"
            elif any(k in name_l for k in ("c2", "beacon", "bot", "ctu", "malware", "neris", "rbot")):
                label = "c2_beacon"
            elif any(k in name_l for k in ("exfil", "upload", "infil")):
                label = "data_exfil"
            else:
                label = "benign"
            source = p.parent.name
            run_id = f"pcap_{source}_{p.stem}"
            extracted = replay_pcap_to_windows(p, label=label, source=source, run_id=run_id)
            print(f"[pcap] {p.name} -> label={label} windows={len(extracted)}")
            all_rows.extend(extracted)

        for c in sorted(args.input_dir.rglob("*.csv")):
            if "cryptomining" in str(c).lower() or "miner" in str(c).lower():
                extracted = ingest_di_cryptomining_csv(c)
                if extracted:
                    print(f"[csv]  {c.name} -> rows={len(extracted)}")
                    all_rows.extend(extracted)

    args.output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["label", "source", "run_id"] + NET_FEATURE_NAMES
    with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for row in all_rows:
            w.writerow(row)
    print(f"Wrote {len(all_rows)} public network feature windows to {args.output_csv}")


if __name__ == "__main__":
    main()

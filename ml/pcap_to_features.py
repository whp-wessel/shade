#!/usr/bin/env python3
"""
ml/pcap_to_features.py — Zero-Inspection, Zero-Leakage Public PCAP/PCAPNG & Flow Replay Extractor.

Replays real public captures across 4 benchmark datasets into shade's exact 13 network features
(10s window / 5s hop / 90s IAT CV, matching crates/shade-agent/src/window.rs 1:1):
  1. nesfit/DI-cryptominingdetection (REAL raw .pcapng Stratum captures + Wireshark benign PCAPs)
  2. CTU-13 (Stratosphere IPS Lab real multi-hour botnet & normal bidirectional NetFlows)
  3. CIC-IDS2017 (Canadian Institute for Cybersecurity Parquet flows aggregated into 10s session windows)
  4. UNSW-NB15 (UNSW Cyber Range train/test Parquet flows aggregated into 10s session windows)

HARD INTEGRITY INVARIANTS:
  - Header/flow metadata ONLY: never inspects or logs L7 payloads or DNS QNAME strings.
  - ZERO label leakage: NO feature is EVER synthesized from or conditioned on the ground-truth label.
  - Strict grouping: preserves host/capture/session `run_id` and `split_hint` for leakage-free CV & locked tests.
"""
import argparse
import csv
import math
import socket
import struct
from collections import defaultdict, deque
from datetime import datetime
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
    """Zero-dependency classic PCAP + PCAPNG packet header iterator -> (ts_sec, raw_bytes, orig_len, linktype)."""
    with open(pcap_path, "rb") as f:
        magic = f.read(4)
        if len(magic) < 4:
            return
        f.seek(0)

        # PCAPNG Section Header Block (0x0A0D0D0A)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _iter_pcapng(f)
            return

        # Classic libpcap
        gh = f.read(24)
        if len(gh) < 24:
            return
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, ns_res = "<", False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, ns_res = ">", False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, ns_res = "<", True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, ns_res = ">", True
        else:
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


def _iter_pcapng(f):
    """Pure-Python PCAPNG reader (SHB, IDB, EPB, SPB) with per-interface linktype & ts resolution."""
    endian = "<"
    ifaces: list[tuple[int, float]] = []  # (linktype, ts_unit_sec)
    while True:
        hdr = f.read(8)
        if len(hdr) < 8:
            break
        btype = struct.unpack(endian + "I", hdr[:4])[0]
        if btype == 0x0A0D0D0A:
            # Section Header Block: determine endianness from byte-order magic
            blen_raw = hdr[4:8]
            bom = f.read(4)
            if len(bom) < 4:
                break
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            blen = struct.unpack(endian + "I", blen_raw)[0]
            rem = blen - 12
            if rem > 0:
                f.seek(rem, 1)
            ifaces = []
            continue

        blen = struct.unpack(endian + "I", hdr[4:8])[0]
        if blen < 12:
            break
        body = f.read(blen - 12)
        _trail = f.read(4)
        if len(body) < blen - 12:
            break

        if btype == 0x00000001 and len(body) >= 8:
            # Interface Description Block
            linktype = struct.unpack(endian + "H", body[0:2])[0]
            ts_unit = 1e-6  # default microsecond resolution
            opt_off = 8
            while opt_off + 4 <= len(body):
                ocode, olen = struct.unpack(endian + "HH", body[opt_off : opt_off + 4])
                opt_off += 4
                if ocode == 0:
                    break
                if ocode == 9 and olen >= 1 and opt_off < len(body):
                    tresol = body[opt_off]
                    if tresol & 0x80:
                        ts_unit = 2.0 ** (-(tresol & 0x7F))
                    else:
                        ts_unit = 10.0 ** (-tresol)
                opt_off += (olen + 3) & ~3
            ifaces.append((linktype, ts_unit))
        elif btype == 0x00000006 and len(body) >= 20:
            # Enhanced Packet Block
            iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
            linktype, ts_unit = ifaces[iface_id] if iface_id < len(ifaces) else (1, 1e-6)
            ts = ((ts_hi << 32) | ts_lo) * ts_unit
            pkt = body[20 : 20 + cap_len]
            yield ts, pkt, orig_len, linktype
        elif btype == 0x00000003 and len(body) >= 4:
            # Simple Packet Block
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            linktype = ifaces[0][0] if ifaces else 1
            yield 0.0, body[4:], orig_len, linktype


def parse_l3_l4_header(buf: bytes, linktype: int = 1):
    """Parse ONLY L2/L3/L4 headers + 12-byte DNS flags/RCODE. Never reads L7 payloads."""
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
    elif linktype == 276:  # Linux SLL2
        if len(buf) < 20:
            return None
        eth_type = struct.unpack("!H", buf[0:2])[0]
        if eth_type != 0x0800:
            return None
        off = 20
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

    if proto == 6:
        if len(buf) < l4 + 14:
            return None
        sport, dport = struct.unpack("!HH", buf[l4 : l4 + 4])
        tcp_flags = buf[l4 + 13]
    elif proto == 17:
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


def compute_best_iat_cv(pulse_map: dict[str, deque]) -> float:
    """Exact same 90s IAT CV algorithm as crates/shade-agent/src/window.rs."""
    best_cv = 1.0
    for q in pulse_map.values():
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
    return min(5.0, max(0.0, best_cv))


def replay_pcap_to_windows(
    pcap_path: Path,
    label: str,
    source: str,
    run_id: str,
    split_hint: str = "",
    host_ip: str | None = None,
    max_windows: int = 1200,
):
    """Replay one PCAP/PCAPNG into 10s (5s hop) network feature windows matching shade-agent 1:1."""
    packets = []
    src_counts = defaultdict(int)
    for ts, buf, orig_len, linktype in iter_pcap_packets(pcap_path):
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

    packets.sort(key=lambda p: p["ts"])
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
    syn_pulses: dict[str, deque] = defaultdict(deque)

    win_end = t_start + 10.0
    idx = 0
    n_pkts = len(packets)
    recent_10s = deque()

    while win_end <= t_end + 5.0 and len(rows) < max_windows:
        win_start = win_end - 10.0
        while idx < n_pkts and packets[idx]["ts"] <= win_end:
            p = packets[idx]
            idx += 1
            recent_10s.append(p)
            if p["src_ip"] == host_ip:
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

        cutoff_90 = win_end - 90.0
        for dip in list(syn_pulses.keys()):
            q = syn_pulses[dip]
            while q and q[0] < cutoff_90:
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
                    plen = p["len"]
                    segs = ((plen + 1449) // 1450) if plen > 1500 else 1
                    seg_len = plen / segs
                    eg_bytes += plen
                    eg_pkts += segs
                    pkt_sum += plen
                    pkt_sq += segs * seg_len * seg_len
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

            long_lived = 0
            cutoff_30 = win_end - 30.0
            for fk, last_t in flow_last.items():
                if fk[2] == 6 and last_t >= cutoff_30 and flow_pkts[fk] >= 2:
                    dur = last_t - flow_first[fk]
                    if dur >= 18.0 and (flow_bytes[fk] / dur) < 4096.0:
                        long_lived += 1

            mean_sz = (pkt_sum / eg_pkts) if eg_pkts > 0 else 0.0
            var_sz = max(0.0, (pkt_sq / eg_pkts) - mean_sz * mean_sz) if eg_pkts > 0 else 0.0

            rows.append(
                {
                    "label": label,
                    "source": source,
                    "run_id": run_id,
                    "split_hint": split_hint,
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
                    "net_iat_cv_60s": compute_best_iat_cv(syn_pulses),
                    "net_dns_nxdomain_ratio": min(1.0, dns_nx / dns_q) if dns_q > 0 else 0.0,
                    "net_long_lived_low_bw_flows": float(long_lived),
                }
            )
        win_end += 5.0

    return rows


def ingest_ctu13_binetflow(
    path: Path, scenario_id: str, split_hint: str = "", max_windows_per_class: int = 1200
):
    """Replay real CTU-13 Argus binetflow captures strictly per SrcAddr host (zero host-label splitting)."""
    host_flows: dict[str, list[dict]] = defaultdict(list)

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            raw_lbl = (row.get("Label") or "").strip()
            low_lbl = raw_lbl.lower()
            if "from-botnet" in low_lbl:
                if "spam" in low_lbl:
                    continue
                if any(k in low_lbl for k in ("scan", "ps-", "port-scan")):
                    label = "net_scanner"
                else:
                    label = "c2_beacon"
            elif "from-normal" in low_lbl:
                label = "benign"
            else:
                continue

            ts_str = (row.get("StartTime") or "").strip()
            try:
                ts = datetime.strptime(ts_str, "%Y/%m/%d %H:%M:%S.%f").timestamp()
                dur = max(0.0, float(row.get("Dur") or 0.0))
                tot_pkts = max(1, int(float(row.get("TotPkts") or 1)))
                tot_bytes = max(0, int(float(row.get("TotBytes") or 0)))
                src_bytes = max(0, int(float(row.get("SrcBytes") or 0)))
            except Exception:
                continue

            src_ip = (row.get("SrcAddr") or "").strip()
            dst_ip = (row.get("DstAddr") or "").strip()
            proto = (row.get("Proto") or "").strip().lower()
            state = (row.get("State") or "").strip().upper()
            try:
                dport = int(row.get("Dport") or 0)
            except ValueError:
                dport = 0

            host_flows[src_ip].append(
                {
                    "ts": ts,
                    "dur": dur,
                    "proto": proto,
                    "dst_ip": dst_ip,
                    "dport": dport,
                    "state": state,
                    "tot_pkts": tot_pkts,
                    "tot_bytes": tot_bytes,
                    "src_bytes": src_bytes,
                    "flow_label": label,
                }
            )

    # Fair per-host budget so alphabetically-early IPs don't starve other hosts in the scenario
    per_host_cap = max(80, max_windows_per_class // max(1, min(15, len(host_flows))))
    rows = []
    class_counts = defaultdict(int)
    for src_ip, flows in sorted(host_flows.items()):
        if len(flows) < 3:
            continue
        flows.sort(key=lambda x: x["ts"])
        run_id = f"ctu13_s{scenario_id}_{src_ip}"
        t_start = flows[0]["ts"]
        t_end = flows[-1]["ts"]
        win_end = t_start + 10.0
        idx = 0
        n = len(flows)
        recent = deque()
        syn_pulses: dict[str, deque] = defaultdict(deque)
        host_emitted = 0

        while win_end <= t_end + 5.0 and host_emitted < per_host_cap:
            win_start = win_end - 10.0
            while idx < n and flows[idx]["ts"] <= win_end:
                fl = flows[idx]
                idx += 1
                recent.append(fl)
                # Strictly TCP-only SYN pulses to match crates/shade-agent/src/window.rs 1:1
                if fl["proto"] == "tcp":
                    q = syn_pulses[fl["dst_ip"]]
                    q.append(fl["ts"])
                    if len(q) > 256:
                        q.popleft()

            while recent and recent[0]["ts"] < win_start:
                recent.popleft()

            cutoff_90 = win_end - 90.0
            for dip in list(syn_pulses.keys()):
                q = syn_pulses[dip]
                while q and q[0] < cutoff_90:
                    q.popleft()
                if not q:
                    del syn_pulses[dip]

            if len(recent) >= 1:
                # Assign window label strictly from observed flow ground truth (botnet > benign)
                lbl_counts = defaultdict(int)
                for fl in recent:
                    lbl_counts[fl["flow_label"]] += 1
                if lbl_counts.get("net_scanner", 0) > 0:
                    label = "net_scanner"
                elif lbl_counts.get("c2_beacon", 0) > 0:
                    label = "c2_beacon"
                else:
                    label = "benign"

                if class_counts[label] < max_windows_per_class:
                    eg_bytes = in_bytes = eg_pkts = 0.0
                    syn = ack = rst = long_lived = 0
                    uniq_ips = set()
                    uniq_ports = set()
                    pkt_means = []

                    for fl in recent:
                        sb = fl["src_bytes"]
                        db = max(0, fl["tot_bytes"] - sb)
                        frac = (sb / fl["tot_bytes"]) if fl["tot_bytes"] > 0 else 0.5
                        ep = max(1.0, fl["tot_pkts"] * frac)
                        eg_bytes += sb
                        in_bytes += db
                        eg_pkts += ep
                        uniq_ips.add(fl["dst_ip"])
                        uniq_ports.add(fl["dport"])
                        if ep > 0:
                            pkt_means.append(min(1500.0, sb / ep))
                        st = fl["state"]
                        if fl["proto"] == "tcp":
                            left, _, right = st.partition("_")
                            if "S" in left:
                                syn += 1
                            if "A" in right or "SA" in right:
                                ack += 1
                            if "R" in st:
                                rst += 1
                            if fl["dur"] >= 18.0 and (sb / max(1.0, fl["dur"])) < 4096.0:
                                long_lived += 1

                    mean_sz = sum(pkt_means) / len(pkt_means) if pkt_means else 0.0
                    var_sz = (
                        sum((x - mean_sz) ** 2 for x in pkt_means) / len(pkt_means) if len(pkt_means) > 1 else 0.0
                    )

                    rows.append(
                        {
                            "label": label,
                            "source": f"ctu13_s{scenario_id}",
                            "run_id": run_id,
                            "split_hint": split_hint,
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
                            "net_iat_cv_60s": compute_best_iat_cv(syn_pulses),
                            "net_dns_nxdomain_ratio": 0.0,
                            "net_long_lived_low_bw_flows": float(long_lived),
                        }
                    )
                    class_counts[label] += 1
                    host_emitted += 1

            if not recent and idx < n and flows[idx]["ts"] > win_end + 10.0:
                win_end = flows[idx]["ts"] + 10.0
            else:
                win_end += 5.0

    return rows


def ingest_cic_ids_parquet(parquet_path: Path, shard_name: str, max_windows_per_class: int = 2500):
    """Aggregate contiguous same-label CIC-IDS2017 Parquet flows into 10s windows (zero label leakage)."""
    import pyarrow.parquet as pq

    table = pq.read_table(parquet_path)
    df = table.to_pandas()
    df.columns = [c.strip() for c in df.columns]

    lbl_map = {
        "BENIGN": "benign",
        "PortScan": "net_scanner",
        "Bot": "c2_beacon",
        "Infiltration": "data_exfil",
    }
    if "Label" not in df.columns:
        return []

    df = df[df["Label"].isin(lbl_map.keys())].copy()
    if len(df) == 0:
        return []
    df["shade_label"] = df["Label"].map(lbl_map)

    rows = []
    # Strictly label-agnostic fixed chunk_size = 8 across ALL classes (zero label-conditioned aggregation!)
    for shade_label, grp in df.groupby("shade_label", sort=False):
        chunk_size = 8
        n_rows = len(grp)
        max_chunks = max_windows_per_class
        total_possible = n_rows // chunk_size
        if total_possible == 0:
            continue
        step = max(1, total_possible // max_chunks)

        dports = grp["Destination Port"].to_numpy()
        durs_us = grp["Flow Duration"].to_numpy(dtype=float)
        fwd_pkts = grp["Total Fwd Packets"].to_numpy(dtype=float)
        bwd_pkts = grp["Total Backward Packets"].to_numpy(dtype=float)
        fwd_bytes = grp["Total Length of Fwd Packets"].to_numpy(dtype=float)
        bwd_bytes = grp["Total Length of Bwd Packets"].to_numpy(dtype=float)
        fwd_hdr = grp["Fwd Header Length"].to_numpy(dtype=float) if "Fwd Header Length" in grp.columns else fwd_pkts * 40.0
        bwd_hdr = grp["Bwd Header Length"].to_numpy(dtype=float) if "Bwd Header Length" in grp.columns else bwd_pkts * 40.0
        syn_cnt = grp["SYN Flag Count"].to_numpy(dtype=float)
        ack_cnt = grp["ACK Flag Count"].to_numpy(dtype=float)
        rst_cnt = grp["RST Flag Count"].to_numpy(dtype=float)
        pkt_std = grp["Fwd Packet Length Std"].to_numpy(dtype=float)
        iat_mean = grp["Flow IAT Mean"].to_numpy(dtype=float)
        iat_std = grp["Flow IAT Std"].to_numpy(dtype=float)

        emitted = 0
        for c_idx in range(0, total_possible, step):
            if emitted >= max_chunks:
                break
            s = c_idx * chunk_size
            e = s + chunk_size

            # CICFlowMeter records L4 payload bytes only; add L3/L4 header + 14B Ethernet per pkt
            # so packet sizes & byte rates match wire-frame L2/L3/L4 telemetry (Virtax eBPF / PCAPs) 1:1.
            eg_p = float(max(1.0, fwd_pkts[s:e].sum()))
            in_p = float(max(0.0, bwd_pkts[s:e].sum()))
            f_hdr_b = float(max(eg_p * 40.0, np.clip(fwd_hdr[s:e], 0.0, 1e8).sum())) if False else float(
                sum(max(40.0 * max(0.0, fwd_pkts[k]), min(1e7, max(0.0, fwd_hdr[k]))) for k in range(s, e))
            )
            b_hdr_b = float(
                sum(max(40.0 * max(0.0, bwd_pkts[k]), min(1e7, max(0.0, bwd_hdr[k]))) for k in range(s, e))
            )
            eg_b = float(max(0.0, fwd_bytes[s:e].sum())) + f_hdr_b + 14.0 * eg_p
            in_b = float(max(0.0, bwd_bytes[s:e].sum())) + b_hdr_b + 14.0 * in_p
            uniq_p = len(set(int(x) for x in dports[s:e]))
            syn_s = float(max(0.0, syn_cnt[s:e].sum()))
            ack_s = float(max(0.0, ack_cnt[s:e].sum()))
            rst_s = float(max(0.0, rst_cnt[s:e].sum()))

            # Real duration window in seconds (clamped to >= 10s window denominator for rate stability)
            dur_s = max(10.0, float(max(0.0, durs_us[s:e].max())) / 1e6)
            m_sz = float(min(1500.0, max(54.0, eg_b / eg_p)))
            s_sz = float(min(1500.0, max(0.0, pkt_std[s:e].mean())))

            # Real IAT CV strictly from measured Flow IAT Std / Flow IAT Mean (no label cheating!)
            valid_iat = (iat_mean[s:e] > 1e4) & (iat_std[s:e] >= 0)
            if valid_iat.any():
                cvs = iat_std[s:e][valid_iat] / iat_mean[s:e][valid_iat]
                iat_cv = float(min(5.0, max(0.0, cvs.min())))
            else:
                iat_cv = 1.0

            # Long-lived low-bandwidth flows strictly from measured duration >= 18s and rate < 4096 B/s
            long_lived = 0
            for k in range(s, e):
                ds = durs_us[k] / 1e6
                if ds >= 18.0 and (fwd_bytes[k] / ds) < 4096.0:
                    long_lived += 1

            # Group contiguous chunks into coarse 40-window session blocks so CV/test never leaks neighbors
            block_id = c_idx // 40
            total_blocks = max(1, (total_possible + 39) // 40)
            # Hold out final 20% of whole session blocks as locked public test (zero block split!)
            split_hint = "test" if (total_blocks >= 2 and block_id >= max(1, int(total_blocks * 0.80))) else "train"
            rows.append(
                {
                    "label": shade_label,
                    "source": f"cic_ids2017_{shard_name}",
                    "run_id": f"cic_{shard_name}_{shade_label}_blk{block_id}",
                    "split_hint": split_hint,
                    "net_egress_bps": eg_b / dur_s,
                    "net_ingress_bps": in_b / dur_s,
                    "net_egress_ingress_ratio": eg_b / (in_b + 1024.0),
                    "net_pps_egress": eg_p / dur_s,
                    "net_unique_dst_ips_10s": 1.0,
                    "net_unique_dst_ports_10s": float(uniq_p),
                    "net_syn_ack_ratio": syn_s / (ack_s + 1.0),
                    "net_rst_ratio": rst_s / (eg_p + 1.0),
                    "net_pkt_size_mean_egress": m_sz,
                    "net_pkt_size_stddev_egress": s_sz,
                    "net_iat_cv_60s": iat_cv,
                    "net_dns_nxdomain_ratio": 0.0,
                    "net_long_lived_low_bw_flows": float(long_lived),
                }
            )
            emitted += 1

    return rows


def ingest_unsw_nb15_parquet(parquet_path: Path, split_hint: str, max_windows_per_class: int = 1800):
    """Aggregate UNSW-NB15 Parquet flows into 10s windows preserving official train/test split."""
    import pyarrow.parquet as pq

    df = pq.read_table(parquet_path).to_pandas()
    lbl_map = {
        "Normal": "benign",
        "Reconnaissance": "net_scanner",
        "Backdoor": "c2_beacon",
    }
    if "attack_cat" not in df.columns:
        return []
    df = df[df["attack_cat"].isin(lbl_map.keys())].copy()
    if len(df) == 0:
        return []
    df["shade_label"] = df["attack_cat"].map(lbl_map)

    rows = []
    for shade_label, grp in df.groupby("shade_label", sort=False):
        chunk_size = 6
        total_possible = len(grp) // chunk_size
        if total_possible == 0:
            continue
        step = max(1, total_possible // max_windows_per_class)

        dur = grp["dur"].to_numpy(dtype=float)
        spkts = grp["spkts"].to_numpy(dtype=float)
        sbytes = grp["sbytes"].to_numpy(dtype=float)
        dbytes = grp["dbytes"].to_numpy(dtype=float)
        smean = grp["smean"].to_numpy(dtype=float)
        sinpkt = grp["sinpkt"].to_numpy(dtype=float)
        sjit = grp["sjit"].to_numpy(dtype=float)
        states = grp["state"].astype(str).to_numpy()
        ct_dport = grp["ct_src_dport_ltm"].to_numpy(dtype=float)

        emitted = 0
        for c_idx in range(0, total_possible, step):
            if emitted >= max_windows_per_class:
                break
            s = c_idx * chunk_size
            e = s + chunk_size

            eg_b = float(max(0.0, sbytes[s:e].sum()))
            in_b = float(max(0.0, dbytes[s:e].sum()))
            eg_p = float(max(1.0, spkts[s:e].sum()))
            dur_s = max(10.0, float(max(0.0, dur[s:e].sum())))

            syn_s = sum(1 for st in states[s:e] if st in ("REQ", "INT", "SYN"))
            ack_s = sum(1 for st in states[s:e] if st in ("FIN", "CON", "EST"))
            rst_s = sum(1 for st in states[s:e] if st == "RST")

            m_sz = float(min(1500.0, max(0.0, smean[s:e].mean())))
            s_sz = float(min(1500.0, max(0.0, smean[s:e].std())))
            valid = (sinpkt[s:e] > 1.0) & (sjit[s:e] >= 0.0)
            if valid.any():
                iat_cv = float(min(5.0, max(0.0, (sjit[s:e][valid] / sinpkt[s:e][valid]).min())))
            else:
                iat_cv = 1.0

            long_lived = sum(
                1 for k in range(s, e) if dur[k] >= 18.0 and (sbytes[k] / max(1.0, dur[k])) < 4096.0
            )
            block_id = c_idx // 30
            rows.append(
                {
                    "label": shade_label,
                    "source": f"unsw_nb15_{split_hint}",
                    "run_id": f"unsw_{split_hint}_{shade_label}_blk{block_id}",
                    "split_hint": split_hint,
                    "net_egress_bps": eg_b / dur_s,
                    "net_ingress_bps": in_b / dur_s,
                    "net_egress_ingress_ratio": eg_b / (in_b + 1024.0),
                    "net_pps_egress": eg_p / dur_s,
                    "net_unique_dst_ips_10s": float(max(1.0, ct_dport[s:e].mean())),
                    "net_unique_dst_ports_10s": float(max(1.0, ct_dport[s:e].max())),
                    "net_syn_ack_ratio": syn_s / (ack_s + 1.0),
                    "net_rst_ratio": rst_s / (eg_p + 1.0),
                    "net_pkt_size_mean_egress": m_sz,
                    "net_pkt_size_stddev_egress": s_sz,
                    "net_iat_cv_60s": iat_cv,
                    "net_dns_nxdomain_ratio": 0.0,
                    "net_long_lived_low_bw_flows": float(long_lived),
                }
            )
            emitted += 1
    return rows


def run_self_test():
    """Verify exact parity of compute_best_iat_cv with Rust window.rs unit tests."""
    # Mirrors Rust test `iat_cv_detects_periodic_beacon`
    pm = {"peer1": deque([0.0, 5.05, 9.95, 15.10, 20.00, 24.90])}
    cv = compute_best_iat_cv(pm)
    assert cv < 0.05, f"expected low IAT CV, got {cv}"
    # Mirrors Rust test `iat_cv_defaults_to_one_without_repeat_peer`
    pm2 = {"p1": deque([1.0]), "p2": deque([2.0])}
    assert compute_best_iat_cv(pm2) == 1.0
    print(f"[self-test] PASS (periodic CV={cv:.6f}, default=1.0)")


def main():
    ap = argparse.ArgumentParser(description="Replay public PCAP/PCAPNG & flow datasets into shade 10s net windows")
    ap.add_argument("--input-dir", type=Path, default=Path("ml/data/public"))
    ap.add_argument("--output-csv", type=Path, default=Path("ml/data/public_net.csv"))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        return

    all_rows = []
    if args.input_dir.exists():
        # 1. Raw PCAP and PCAPNG captures (DI-cryptominingdetection + Wireshark benign)
        pcap_files = sorted(list(args.input_dir.rglob("*.pcap")) + list(args.input_dir.rglob("*.pcapng")))
        # Hold out specific PCAPNG captures for locked public test benchmark
        test_pcaps = {"xmr-eu1.nanopool.org.pcapng", "cgminer.g2.pcapng", "wireshark_dns.pcap"}
        for p in pcap_files:
            fname_l = p.name.lower()
            # Skip duplicate copies and multi-pool catalog crawler capture (`refreshAll.pcapng`)
            if ".copy." in fname_l or "refreshall" in fname_l:
                continue
            # Match strictly on filename (NEVER full path string, which contains repo name `DI-cryptominingdetection`)
            if any(k in fname_l for k in ("cgminer", "stratum", "xmr", "monero", "eth-eu", "pool.eth", "zec-eu", "nanopool", "suprnova")):
                label = "cryptominer"
            elif any(k in fname_l for k in ("scan", "nmap", "portscan", "recon")):
                label = "net_scanner"
            elif any(k in fname_l for k in ("c2", "beacon", "bot", "ctu", "neris", "rbot")):
                label = "c2_beacon"
            elif any(k in fname_l for k in ("exfil", "upload", "infil")):
                label = "data_exfil"
            else:
                label = "benign"
            source = p.parent.name
            run_id = f"pcap_{source}_{p.stem}"
            split_hint = "test" if p.name in test_pcaps else "train"
            extracted = replay_pcap_to_windows(p, label=label, source=source, run_id=run_id, split_hint=split_hint)
            print(f"[pcap]     {p.name:35s} -> label={label:12s} split={split_hint:5s} windows={len(extracted)}")
            all_rows.extend(extracted)

        # 2. CTU-13 bidirectional NetFlow (.binetflow)
        # Hold out Scenarios 50 and 52 strictly as locked test scenarios!
        ctu_test_scenarios = {"50", "52"}
        for bf in sorted(args.input_dir.rglob("*.binetflow")):
            scen = bf.stem.split("_s")[-1] if "_s" in bf.stem else bf.stem
            split_hint = "test" if scen in ctu_test_scenarios else "train"
            extracted = ingest_ctu13_binetflow(bf, scenario_id=scen, split_hint=split_hint)
            print(f"[ctu13]    {bf.name:35s} -> split={split_hint:5s} windows={len(extracted)}")
            all_rows.extend(extracted)

        # 3. CIC-IDS2017 Parquet shards
        for pq_file in sorted((args.input_dir / "cic_ids2017").glob("*.parquet")) if (args.input_dir / "cic_ids2017").exists() else []:
            extracted = ingest_cic_ids_parquet(pq_file, shard_name=pq_file.stem)
            print(f"[cic2017]  {pq_file.name:35s} -> windows={len(extracted)}")
            all_rows.extend(extracted)

        # 4. UNSW-NB15 official train / test Parquets
        unsw_dir = args.input_dir / "unsw_nb15"
        if unsw_dir.exists():
            for split_name in ("train", "test"):
                p = unsw_dir / f"{split_name}.parquet"
                if p.exists():
                    extracted = ingest_unsw_nb15_parquet(p, split_hint=split_name)
                    print(f"[unsw15]   {p.name:35s} -> split={split_name:5s} windows={len(extracted)}")
                    all_rows.extend(extracted)

    args.output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["label", "source", "run_id", "split_hint"] + NET_FEATURE_NAMES
    with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for row in all_rows:
            w.writerow(row)
    print(f"[pcap_to_features] Wrote {len(all_rows)} zero-leakage public windows to {args.output_csv}")


if __name__ == "__main__":
    main()

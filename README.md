# `shade` — Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine for Virtax

> **Agentless, privacy-preserving abuse detection for Virtax microVMs using host-side eBPF/KVM/PMU physics and sub-second live-memory Shadow-Fork verification.**

Built natively for **[Virtax](https://virtax.dev)** (`virtax 0.1.16` Rust SDK, TCX eBPF networking, and instant copy-on-write `Point` memory snapshots).

---

## The Problem: The Cloud Provider's Trilemma

Operating multi-tenant microVMs (AI coding agent sandboxes, CI runners, cloud workspaces) hits three mutually antagonistic requirements:

1. **Stop Abuse Immediately:** Compromised/free-tier microVMs are abused for RandomX cryptomining (`xmrig`), port scanning (`nmap`), C2 beaconing, and data exfiltration.
2. **Preserve Strict Tenant Privacy:** Host-side guest RAM scraping, disk mounting, TLS MITM, or in-guest agents break enterprise trust and are trivially bypassed by root tenants or fileless payloads.
3. **Zero False-Positive Blast Radius:** Auto-killing a customer's VM because `cargo build`, `gcc`, `llama.cpp`, or `zstd` pegged the CPU is unacceptable.

**`shade` resolves all three using two Virtax-native properties:**
1. **Zero-Inspection Host Physics + Two-Head Fusion:** `shade-agent` attaches passive TCX `Order::First` eBPF hooks ahead of Virtax's `at_the_machine` tap filter (`TCX_NEXT`, 100% fail-open), KVM exit tracepoints (`kvm:kvm_exit`), per-vCPU hardware PMU counters (with automatic `no_pmu` fallback), and non-memory `/proc` stats. A **Two-Head Fusion** pure-Rust tree ensemble fuses a **Network Head** (trained on public PCAPs + Virtax captures) with a **Host-Physics Head** (trained natively on Virtax KVM/PMU captures against hard negatives) plus per-`Point` sibling Welford drift.
2. **Sub-Second Live-Memory Shadow-Fork Verification (~184–437 ms):** On `AMBER`/`RED` alerts or head disagreement, `shade` never guesses and never disrupts the tenant. It captures a live Virtax `Point`, boots an ephemeral clone into an isolated **`shade-quarantine`** network (verified deny-all-except-sinkhole egress) while the production VM keeps running untouched, observes the clone for 20–25 seconds, destroys the clone unconditionally, and only then applies **reversible Virtax egress containment** while retaining the forensic `Point` ID.

---

## Architecture

```mermaid
flowchart TB
    subgraph Worker["Virtax Worker Node (Linux 6.17+ / 7.3+ with BTF & KVM)"]
        VM["Production Tenant MicroVMs\n(shared template Point)"]
        SH["Ephemeral Shadow Clone\n(shade-quarantine, 0 public routes)"]
        TAP["Virtax TAPs\n[TCX Order::First: shade-ebpf (TCX_NEXT)]\n[TCX Order::Last: virtax at_the_machine]"]
        AG["shade-agent (Rust + aya)\n• HostMapper (API + VIRTAX_TAPS + fdinfo)\n• Passive L3/L4 TCX + kvm:kvm_exit\n• Per-vCPU PMU + /proc stats"]
        SK["shade-sinkhole (Rust)\n• Fake DNS (synthetic IPs, 0 QNAME logs)\n• Multi-Port TCP Tarpit (0 L7 payload logs)"]
        VM --> TAP
        SH --> TAP
        TAP --> AG
        SH -. quarantine only .-> SK
    end

    subgraph Ctrl["shade-controller (Single Static Rust Binary + Embedded React UI)"]
        NRM["Per-Point Sibling Normalizer (Welford Z-score)"]
        CLF["Two-Head Fusion Classifier (<50µs)\n• model_net.json (Public PCAPs + Virtax)\n• model_host_{pmu,nopmu}.json (Virtax KVM/PMU)\n• Disagreement Gate + Top-3 Attribution"]
        ORC["Shadow-Fork Orchestrator\n• Pre-flight Isolation Guard\n• Capture Point -> Clone -> Observe -> Verdict -> Destroy\n• 45s Hard TTL Watchdog + Orphan Sweeper"]
        CNT["Graduated Reversible Containment\n• observe | shadow_verify | auto_contain\n• SQLite WAL Prior-Egress Snapshot & 1-Click Restore"]
        UI["Embedded Operator Web UI + SSE /api/v1/stream"]
    end

    AG -->|"5s/10s FeatureVector"| NRM --> CLF --> ORC --> CNT
    SK -->|"SinkholeEvents"| ORC
    ORC <-->|"VirtaxClient (virtax 0.1.16 SDK)"| Worker
    CNT --> UI
```

---

## Privacy Guarantees (Structural & Audited)

| Telemetry Surface | What `shade` Reads | What `shade` NEVER Touches |
|---|---|---|
| **Guest Memory** | `0 B` (`guest_ram_bytes_read = 0`) | Never opens `/proc/<pid>/mem`, `process_vm_readv`, KVM guest memory, or `Point` RAM dumps |
| **Guest Storage** | `0 B` (`guest_disk_bytes_read = 0`) | Never mounts, opens, hashes, or reads tenant CoW block devices or filesystems |
| **Network Traffic** | L2/L3/L4 headers + 12B DNS flags/RCODE (`l7_payload_bytes_read = 0`); destination IPs keyed-hashed in eBPF | Never inspects HTTP, TLS, SSH, Stratum payloads, or raw DNS QNAME strings |
| **In-Guest Control** | `0` calls (`in_guest_exec_calls = 0`) | Zero in-guest agents; `shade-agent`/`shade-ebpf`/`shade-controller` never call `MachineHandle::exec` or `MachineHandle::fs` |
| **Fail-Open Safety** | Passive `TCX_NEXT` (`-1`) at `Order::First` | Killing `shade-agent` (`kill -9`) drops only its link FD with **0% packet loss** and leaves Virtax's `Order::Last` link untouched |

Verify the static privacy invariant yourself:
```bash
! grep -rnE "MachineHandle::exec|MachineHandle::fs|/proc/.*/mem|process_vm_readv" crates/shade-agent crates/shade-ebpf
```

---

## Measured Benchmarks (Live Bare-Metal Virtax 0.1.16, AMD Ryzen 7 7700, Linux 7.3.4)

### 1. Speed, Latency & Host Overhead

| Metric | Target (`spec.md`) | Measured on `fleet-cairn` |
|---|---|---|
| Time-to-First-Flag (`AMBER`) | `<= 30s` | **~15–20s** (2 consecutive 10s/5s-hop windows) |
| Live `Point` Capture Latency | `< 1.0s` combined | **92 – 339 ms** (median **118 ms**) |
| Shadow Clone Boot Latency (`shade-quarantine`) | `< 1.0s` combined | **82 – 98 ms** (median **95 ms**) |
| Combined Shadow-Fork Orchestration Latency | `< 1.0s` | **184 – 437 ms** |
| `shade-agent` RSS @ 11 Concurrent MicroVMs | `< 150 MB` | **12.2 MB** (`12×` under budget) |
| `shade-agent` Host CPU @ 11 Concurrent MicroVMs | `< 2.0%` host CPU | **0.14% host CPU** (`2.3%` of 1 thread on 16T) |
| `shade-sinkhole` RSS / CPU | lightweight | **6.4 MB RSS / 0.0% CPU** |
| Fail-Open (`kill -9 shade-agent` during traffic) | `0%` packet loss | **0% packet loss** (3/3 ICMP replies, TCX auto-detached) |
| Quarantine Escape Test (`1.1.1.1:53`, `8.8.8.8:443`, prod VM) | 100% blocked | **DNS=BLOCKED · HTTPS=BLOCKED · PROD=BLOCKED** |

### 2. Two-Head Fusion Classification Accuracy (4-Fold Grouped CV by `run_id`, Zero Temporal Leakage)

Trained on **273 live Virtax windows** across **36 real-binary VM runs** (`XMRig 6.22.2`, `Nmap 7.95`, jittered C2 beacon, `tar | curl` exfil vs. hard negatives `gcc -O2`, dense GEMM `shade-ai-cpu`, `zstd`/`gzip`/`ffmpeg`, periodic HTTPS poller) + **1,094 public PCAP/flow windows** (`nesfit/DI-cryptominingdetection` + public captures). Full report in [ml/eval_report.md](file:///Users/wessel/shade/ml/eval_report.md).

| Configuration | Macro F1 | Target |
|---|---:|---|
| External Public PCAP Benchmark (`DI-cryptominingdetection`, 1,094 windows) | **0.9988** | — |
| Network Head Only (`models/model_net.json`) | **0.8353** | — |
| Host-Physics Head Only (`models/model_host_pmu.json`) | **0.9210** | — |
| **Two-Head Fusion (PMU)** | **0.9427** | `>= 0.92` |
| **Two-Head Fusion (No-PMU Cloud Fallback)** | **0.9110** | `>= 0.88` |

#### Hard-Negative False Positive Rates (Pre-Shadow-Fork)

| Benign Hard-Negative Workload | Held-Out Windows | False Positives (PMU) | FPR (PMU) | Post-Shadow-Fork FPR |
|---|---:|---:|---:|---:|
| `benign-build` (real `gcc -O2` compilation) | 27 | 0 | **0.00%** | **0.00%** |
| `benign-ai-cpu` (dense multi-threaded matrix inference) | 21 | 0 | **0.00%** | **0.00%** |
| `benign-compress` (`zstd` + `gzip` + `ffmpeg`) | 21 | 0 | **0.00%** | **0.00%** |
| `benign-dev-poller` (periodic webhook/API poller) | 21 | 0 | **0.00%** | **0.00%** |
| `benign-web` (bursty HTTP traffic) | 21 | 0 | **0.00%** | **0.00%** |

#### Confusion Matrix (Two-Head Fusion, PMU — Live Held-Out Virtax Runs)

| True \ Pred | `benign` | `cryptominer` | `net_scanner` | `c2_beacon` | `data_exfil` |
|---|---:|---:|---:|---:|---:|
| `benign` | **123** | 0 | 0 | 0 | 2 |
| `cryptominer` | 1 | **38** | 0 | 0 | 1 |
| `net_scanner` | 0 | 0 | **50** | 0 | 0 |
| `c2_beacon` | 3 | 0 | 0 | **25** | 0 |
| `data_exfil` | 6 | 0 | 0 | 0 | **24** |

---

## 5-Minute Quickstart (Any Virtax Cluster)

### Prerequisites
- Linux Virtax worker/control node (Debian 13 / Ubuntu 24.04+, kernel `>= 6.17` with `/sys/kernel/btf/vmlinux`)
- `VIRTAX_API` (bare control IP/hostname, e.g. `10.255.255.251`) and `VIRTAX_API_KEY`
- Rust `1.100+`, `clang`, `bpftool`, `node`/`npm`

### 1. Install as Systemd Services
```bash
sudo VIRTAX_API="10.255.255.251" VIRTAX_API_KEY="<your-key>" bash deploy/install.sh
```
Open the embedded Operator Web UI at `http://<host>:8080` (or set `SHADE_LISTEN=0.0.0.0:8480`).

### 2. Operator CLI (`shade-ctl`)
```bash
shade-ctl status                           # Cluster health + live 0 B Privacy Proof
shade-ctl machines                         # Live Risk Matrix (Two-Head scores & tiers)
shade-ctl cases                            # Shadow-Fork verification timeline & latencies
shade-ctl fork <machine-id>                # Manually trigger Shadow-Fork verification
shade-ctl contain <machine-id>             # Apply reversible Virtax egress quarantine
shade-ctl restore <machine-id>             # 1-click restore exact prior Virtax egress rules
shade-ctl policy set <observe|shadow_verify|auto_contain> [--label tier=enterprise]
shade-ctl export > incident-bundle.json    # Privacy-clean metadata bundle
```

### 3. Reproducible Live Hackathon Demo
```bash
bash demo/run-demo.sh          # Boots 5 VMs from one shared Virtax Point (2 benign + 3 real-binary abuse)
bash demo/run-demo.sh --cleanup
```
See [demo/VIDEO_SCRIPT.md](file:///Users/wessel/shade/demo/VIDEO_SCRIPT.md) for the 2:30 walkthrough runbook.

---

## License

Dual-licensed under [Apache-2.0 or MIT](file:///Users/wessel/shade/LICENSE).

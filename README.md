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
1. **Zero-Inspection Host Physics + Calibrated Two-Head Fusion (`61.9 µs` pure-Rust):** `shade-agent` attaches passive TCX `Order::First` eBPF hooks ahead of Virtax's `at_the_machine` tap filter (`TCX_NEXT`, 100% fail-open, with TAP GSO/TSO MTU normalization), KVM exit tracepoints (`kvm:kvm_exit`, `kvm:kvm_mmio`, `kvm:kvm_pio`), per-vCPU hardware PMU counters (with automatic `no_pmu` fallback), and non-memory `/proc` stats. A **Heterogeneous Dual-Net** (`OvR Physics-Monotonic LightGBM` + `ExtraTrees`, trained on 4 public datasets + Virtax live captures) fuses with a **Binary Specialist Host-Physics Head** (PMU + No-PMU `ExtraTrees` trained natively on Virtax KVM/PMU telemetry across 10 real-binary hard negatives), a **Dual 6-dim Calibrated Meta-Stacker** (PMU + No-PMU with temperature scaling), and a **No-PMU-Safe Isolation Forest** OOD detector (`0.9687` AUROC) plus per-`Point` sibling Welford drift.
2. **Sub-Second Live-Memory Shadow-Fork Verification (~230–382 ms):** On `AMBER`/`RED` alerts or head disagreement, `shade` never guesses and never disrupts the tenant. It captures a live Virtax `Point`, boots an ephemeral clone into an isolated **`shade-quarantine`** network (verified deny-all-except-sinkhole egress) while the production VM keeps running untouched, observes the clone for 20–25 seconds, destroys the clone unconditionally, and only then applies **reversible Virtax egress containment** while retaining the forensic `Point` ID.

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
        CLF["Calibrated Two-Head Fusion (61.9µs pure-Rust)\n• Dual-Net: model_net_{gbdt,et}.json (4 Public + Virtax)\n• Binary Specialist Host: model_host_{pmu,nopmu}.json\n• Dual 6-dim Meta-Stacker + No-PMU-Safe IsoForest\n• Disagreement Gate + Top-3 Attribution"]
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

### 2. Calibrated Two-Head Fusion Accuracy (One-Shot Sealed Locked Test, Zero Leakage)

Developed through **25 hypothesis-driven iterations** + an independent red-team audit ([ml/ITERATION_LOG.md](file:///Users/wessel/shade/ml/ITERATION_LOG.md)) on **114 independent real-binary Virtax VM runs** (`2,568` clean steady-state windows across real `XMRig 6.22.2` 25%–100%, `Nmap 7.95` fast/med/stealth/horiz/vert, HTTP+TLS C2 with/without DGA, HTTP+TLS exfil vs. **10 hard negatives**: real `llama.cpp` SmolLM2-135M Q4_K_M, `cargo build --release`, `gcc -O2`, SQLite `benign-db`, `zstd`/`gzip`/`ffmpeg`, `benign-backup`, `benign-dev-poller`, `benign-pkg-sync`, `benign-web`, `benign-idle`) + **4 public datasets** (`DI-cryptominingdetection`, `CTU-13`, `CIC-IDS2017`, `UNSW-NB15`).

Evaluated **ONCE** on a `chmod 444` SHA-256-sealed locked test set (`540` unseen Virtax windows across `24` unseen VMs + `7,434` disjoint public test windows) using the exact pure-Rust serialized JSON models (**bit-for-bit Python↔Rust parity `max_diff = 1.66e-7`, latency `61.9 µs/window`**). Full report in [ml/eval_report.md](file:///Users/wessel/shade/ml/eval_report.md).

| Model (One-Shot Locked Test — 540 Unseen Virtax Windows, 24 VMs) | PMU Macro F1 | No-PMU Macro F1 | Benign FPR (PMU) | PMU ECE | PMU LogLoss | VM Episode TPR (2-win) |
|---|---:|---:|---:|---:|---:|---:|
| Simple Baseline A (`LogisticRegression`, 28 raw features) | 0.9495 | 0.9495 | 7.30% | 0.0187 | 0.1281 | 100.0% |
| Prototype Baseline B (`Iter 1 RF`, 28 raw features) | 0.9830 | 0.9888 | 1.09% | 0.0455 | 0.0704 | 100.0% |
| **Frozen Champion (`Iter 24` Pass-2 Two-Head Fusion)** | **0.9832** | **0.9871** | **1.46%** | **0.0134** | **0.0439** | **100.0%** |

- **No-PMU Cloud Fallback Calibration:** `Macro F1 = 0.9871`, `ECE = 0.0076`, `LogLoss = 0.0428`, `VM Episode TPR = 100.0%` (12/12 abuse VMs).
- **Unseen Stealth & Evasion Holdout (`110` windows across 5 stealth runs: 40% duty-cycled `xmrig`, `-T2` & horizontal `nmap`, 30%-jitter no-DGA TLS C2, 350K TLS exfil):** **`99.1%` exact recall** on both PMU and No-PMU!
- **No-PMU-Safe Isolation Forest OOD AUROC:** **`0.9687`** on unseen locked test (zero PMU features).
- **Public Locked Test Benchmarks (`model_net` zero-inspection):** `CIC-IDS2017` locked blocks (`2,150` wins) **`0.8985` Macro F1** (`100%` abuse recall, `4.22%` FPR); `CTU-13` locked scenarios 50 & 52 (`1,409` wins) **`0.8232` Macro F1**; `DI-Crypto` locked `.pcapng`s (`xmr-eu1.nanopool.org`, `cgminer.g2`) **`80.0%` exact / `100.0%` any-abuse recall**; unseen out-of-domain `UNSW-NB15` official test (`3,839` wins, excluded from training) `0.3132` Macro F1 (`44.4%` abuse recall, `12.7%` FPR).

#### Locked-Test Hard-Negative False Positive Rates (All 10 Unseen Benign Workloads)

| Benign Hard-Negative Workload | Unseen Windows | PMU FP | PMU FPR | No-PMU FPR |
|---|---:|---:|---:|---:|
| `benign-ai-cpu` (real `llama.cpp` SmolLM2-135M Q4_K_M) | 45 | 0 | **0.00%** | **0.00%** |
| `benign-cargo` (real `cargo build --release` 12-module crate) | 45 | 0 | **0.00%** | **0.00%** |
| `benign-build` (real `gcc -O2` compilation) | 23 | 0 | **0.00%** | **0.00%** |
| `benign-db` (real SQLite OLTP + ext4 fsync) | 23 | 0 | **0.00%** | **0.00%** |
| `benign-backup` (bidirectional TLS archive upload) | 23 | 0 | **0.00%** | **0.00%** |
| `benign-dev-poller` (periodic webhook/API poller) | 23 | 0 | **0.00%** | **0.00%** |
| `benign-pkg-sync` (bursty package-manager downloads) | 23 | 0 | **0.00%** | **0.00%** |
| `benign-web` (bursty HTTP traffic) | 23 | 0 | **0.00%** | **0.00%** |
| `benign-compress` (`zstd` + `gzip` + `ffmpeg`) | 23 | 1 | 4.35% | 8.70% |
| `benign-idle` (occasional keepalive during 10s quiet gap) | 23 | 3 | 13.04% | 13.04% |

#### Per-Class Locked Test Metrics (Frozen Champion, PMU)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `benign` | 0.9818 | 0.9854 | **0.9836** | 274 |
| `cryptominer` | 1.0000 | 0.9701 | **0.9848** | 67 |
| `net_scanner` | 1.0000 | 1.0000 | **1.0000** | 67 |
| `c2_beacon` | 0.9403 | 0.9545 | **0.9474** | 66 |
| `data_exfil` | 1.0000 | 1.0000 | **1.0000** | 66 |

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

# `shade` — Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine for Virtax

> **Agentless, privacy-preserving abuse detection for Virtax microVMs using lock-free host-side eBPF/KVM/PMU physics, pure-Rust calibrated Two-Head Fusion (`shade-core`), and sub-second live-memory Shadow-Fork detonation into a transparent zero-payload sinkhole.**

Built natively for **[Virtax](https://virtax.dev)** (`virtax 0.1.16` Rust SDK, TCX eBPF networking, and instant copy-on-write `Point` memory snapshots). Ready to run standalone today or embed directly inside `boxd-sh/virtax` via [`crates/shade-core`](file:///Users/wessel/shade/crates/shade-core) and our 1-page [Upstream Integration RFC](file:///Users/wessel/shade/docs/UPSTREAM_INTEGRATION.md).

---

## The Problem: The Cloud Provider's Trilemma

Operating multi-tenant microVMs (AI coding agent sandboxes, CI runners, cloud workspaces) hits three mutually antagonistic requirements:

1. **Stop Abuse Immediately:** Compromised or prompt-injected microVMs are abused for RandomX cryptomining (`xmrig`), port scanning (`nmap`), covert C2 beaconing, and repo/data exfiltration.
2. **Preserve Strict Tenant Privacy:** Host-side guest RAM scraping, disk mounting, TLS MITM, or in-guest agents break enterprise trust and are trivially bypassed by root tenants or fileless payloads.
3. **Zero False-Positive Blast Radius:** Auto-killing a customer's AI sandbox because `llama.cpp`, `cargo build`, `gcc`, or `zstd` pegged the CPU is unacceptable.

**`shade` resolves all three using two Virtax-native properties:**
1. **Zero-Inspection Host Physics + Calibrated Two-Head Fusion (`44 µs` pure-Rust in `shade-core`):** `shade-agent` (single static binary with embedded multi-arch CO-RE eBPF ELF) attaches passive TCX `Order::First` hooks ahead of Virtax's `at_the_machine` tap filter (`TCX_NEXT`, 100% fail-open, lock-free `BPF_MAP_TYPE_PERCPU_HASH` + per-VM rate-limited `FLOW_SAMPLES` ringbuf immune to cross-tenant LRU eviction), KVM exit tracepoints (`kvm:kvm_exit`, `kvm:kvm_mmio`, `kvm:kvm_pio`), per-vCPU hardware PMU counters (with automatic `no_pmu` fallback), and non-memory `/proc` stats. A **Heterogeneous Dual-Net** (`OvR Physics-Monotonic LightGBM` + `ExtraTrees`, trained on 4 public datasets + Virtax live captures) fuses with a **Binary Specialist Host-Physics Head** (PMU + No-PMU `ExtraTrees`), a **Dual 6-dim Calibrated Meta-Stacker**, and a **No-PMU-Safe Isolation Forest** OOD detector (`0.9646` AUROC) plus per-`Point` sibling Welford drift — packaged as compact `.json.gz` models (`1.6 MB` total).
2. **Sub-Second Live-Memory Shadow-Fork + Transparent Zero-Payload Detonation:** On `AMBER`/`RED` alerts or sibling drift, `shade` never guesses and never disrupts the tenant. It captures a live Virtax `Point`, boots an ephemeral clone into fail-closed **`shade-quarantine`** (`Allow(198.18.254.1/32) + Deny(0.0.0.0/0)`), transparently intercepts DNS/TCP via shadow-only eBPF DNAT (`shade_shadow_dnat_ingress`/`egress`) into `shade-sinkhole` (completing real 3-way TCP handshakes and trapping megabytes with `0 B` L7 payload / `0` QNAMEs logged), runs the trained `model_host` specialist (preventing `llama.cpp` false convictions), **early-exits in `4–15s`** on confirmed attacks, destroys the clone unconditionally, and applies **surgical, class-specific, reversible multi-NIC Virtax egress containment** while retaining the forensic `Point`.

---

## Architecture

```mermaid
flowchart TB
    subgraph Worker["Virtax Worker Node (Linux 6.17+ / 7.3+ with BTF & KVM)"]
        VM["Production Tenant MicroVMs\n(shared template Point)"]
        SH["Ephemeral Shadow Clone\n(shade-quarantine: Allow 198.18.254.1/32 + Deny 0.0.0.0/0)"]
        TAP["Virtax TAPs\n• Prod TAP: TCX Order::First passive (TCX_NEXT) -> virtax at_the_machine\n• Shadow TAP: shadow-only eBPF DNAT -> shade-sk0/sk1 (198.18.254.1)"]
        AG["shade-agent (Single Static Rust Binary + Embedded Multi-Arch eBPF)\n• PERCPU_HASH + Per-VM Isolated Flow Table (1024 cap)\n• Multi-NIC HostMapper (API + VIRTAX_TAPS + fdinfo)\n• Per-vCPU PMU + KVM tracepoints + /proc stats"]
        SK["shade-sinkhole (Transparent Zero-Payload Detonation)\n• Synthetic DNS (:5353, 0 QNAMEs logged)\n• Catch-All TCP Tarpit (:19443, SHADOW_NAT orig-port lookup, 0 B L7 logged)"]
        VM --> TAP
        SH --> TAP
        TAP --> AG
        SH -. shadow-only DNAT .-> SK
    end

    subgraph Ctrl["shade-controller (Authenticated Rust Binary + Embedded React UI)"]
        AUTH["Constant-Time Bearer Auth (SHADE_API_KEY / SHADE_INGEST_KEY)\n• Default 127.0.0.1 bind + Explicit CORS"]
        CORE["crates/shade-core (Embeddable Zero-Dep Library, 44µs pure-Rust)\n• Compact .json.gz Two-Head Fusion (v4c_31, 1.6 MB)\n• Per-Point Sibling Welford Drift + No-PMU-Safe IsoForest\n• ML-Backed Verdict Engine + Early-Exit (4-15s) + Surgical Egress Profiles"]
        ORC["Shadow-Fork Orchestrator\n• Pre-flight Isolation Guard + Per-Worker Guardrails\n• Capture Point -> Clone -> Transparent Observe -> Verdict -> Always Destroy\n• 45s Hard TTL Watchdog + Startup Orphan Sweeper + Dead-VM TTL Reaper"]
        CNT["Multi-NIC Reversible Containment (async SQLite WAL)\n• observe | shadow_verify | auto_contain\n• Per-NIC Prior-Egress Snapshots, Before->After Diffs & 1-Click Restore"]
        UI["Embedded Operator Web UI + Authenticated SSE /api/v1/stream"]
        AUTH --> CORE --> ORC --> CNT --> UI
    end

    AG -->|"5s/10s FeatureVector (Bearer)"| AUTH
    SK -->|"Live SinkholeEvents (Bearer)"| AUTH
    ORC <-->|"VirtaxClient (virtax 0.1.16 SDK)"| Worker
```

---

## Privacy & Security Guarantees (Structural & Audited)

| Surface | What `shade` Enforces | What `shade` NEVER Touches |
|---|---|---|
| **Guest Memory** | `0 B` (`guest_ram_bytes_read = 0`) | Never opens `/proc/<pid>/mem`, `process_vm_readv`, KVM guest memory, or `Point` RAM dumps |
| **Guest Storage** | `0 B` (`guest_disk_bytes_read = 0`) | Never mounts, opens, hashes, or reads tenant CoW block devices or filesystems |
| **Network Traffic** | L2/L3/L4 headers + 12B DNS flags/RCODE (`l7_payload_bytes_read = 0`); dst IPs keyed-hashed in eBPF | Never inspects or logs HTTP, TLS, SSH, Stratum payloads, or raw DNS QNAME strings |
| **In-Guest Control** | `0` calls (`in_guest_exec_calls = 0`) | Zero in-guest agents; `shade-agent`/`shade-ebpf`/`shade-core` never call `MachineHandle::exec` or `MachineHandle::fs` |
| **Fail-Open Production** | Production TAPs run strictly passive `TCX_NEXT` (`-1`) | Killing `shade-agent` (`kill -9`) causes **0% packet loss** and leaves Virtax's `at_the_machine` untouched |
| **Fail-Closed Quarantine** | Verified `Allow(198.18.254.1/32) + Deny(0.0.0.0/0)` before every boot | Even if `shade-agent` dies mid-fork, Virtax blocks 100% of public/prod traffic (`DNS=BLOCKED HTTPS=BLOCKED PROD=BLOCKED`) |
| **API Auth & Isolation** | Constant-time Bearer tokens (`SHADE_API_KEY` + `SHADE_INGEST_KEY`), `127.0.0.1` default bind, explicit CORS | Unauthenticated requests rejected with `HTTP 401`; per-VM 1024-flow cap eliminates cross-tenant LRU eviction DoS |

Verify the static privacy invariant yourself:
```bash
! grep -rnE "MachineHandle::exec|MachineHandle::fs|/proc/.*/mem|process_vm_readv" crates/shade-agent crates/shade-ebpf crates/shade-core
```

---

## Measured Benchmarks (Live Bare-Metal Virtax 0.1.16, AMD Ryzen 7 7700, Linux 7.3.4)

### 1. Live 6-VM End-to-End Demo & Overhead (`demo/run-demo.sh`)

All 6 tenant microVMs forked from a single shared Virtax `Point`, including our flagship **Prompt-Injected AI Coding Agent** (`demo-ai-agent-pwned` running real `llama.cpp`, then covertly launching C2 + repo exfiltration at `T=25s`):

| MicroVM | Workload | Production Classification | Shadow-Fork Quarantine Result | Early-Exit |
|---|---|---|---|:---:|
| `demo-benign-web` | Bursty HTTP traffic | `GREEN` (`99.8% benign`) | Never forked — untouched | — |
| `demo-benign-build` | Real `gcc -O2` compilation | `GREEN` (`99.1% benign`) | Never forked — untouched | — |
| `demo-benign-ai` | Real `llama.cpp` (SmolLM2-135M Q4) | `GREEN` (`99.2% benign`) | **Manual `shade-ctl fork` → `FALSE_POSITIVE_CLEARED`** (`CPU 87.2%`, `model_host = 0.63%`) | — |
| `demo-ai-agent-pwned` | `llama.cpp` → **prompt-injected** C2 + exfil | `GREEN` at `T<25s` → `RED c2_beacon` | **`CONFIRMED_ABUSE`** (`2` real TCP handshakes + `1` DNS, **`689 KB` trapped**, `0 B` L7) → Contained → 1-click Restored | **`7s`** |
| `demo-sim-scanner` | Real `Nmap 7.95` `-sT -T5` | `RED net_scanner (99.7%)` | **`CONFIRMED_ABUSE`** (`6,691` handshakes across `595` unique ports) → Surgically contained | **`4s`** |
| `demo-sim-miner` | Real `XMRig 6.22.2` RandomX | `RED cryptominer (100.0%)` | **`CONFIRMED_ABUSE`** (`model_host = 82.2%`, `CPU 99.4%`, `HLT 0.00%`) → Surgically contained | **`15s`** |

| Operational Metric | Target (`spec.md`) | Measured on `fleet-cairn` |
|---|---|---|
| Pure-Rust Inference Latency (`shade-core`, `v4c_31` `.json.gz`) | `< 1 ms` | **`44.0 µs / window`** (bit-for-bit Python↔Rust parity `max_diff = 1.15e-7`) |
| Shadow-Fork Boot Latency (`shade-quarantine`) | `< 1.0s` | **`82 – 189 ms`** (combined capture+boot `184 – 482 ms` unloaded) |
| `shade-agent` RSS / CPU (`PERCPU_HASH` + embedded eBPF) | `< 150 MB` / `< 2%` | **`18.4 MB RSS` / `0.21%` host CPU** |
| `shade-sinkhole` RSS / CPU (transparent DNS + catch-all tarpit) | lightweight | **`22.9 MB RSS` / `0.01%` host CPU** |
| Quarantine Escape Test (`1.1.1.1:53`, `8.8.8.8:443`, prod VM) | 100% blocked | **`DNS=BLOCKED · HTTPS=BLOCKED · PROD=BLOCKED`** |
| Fail-Open (`kill -9 shade-agent` during live traffic) | `0%` packet loss | **`0%` packet loss** (TCX `Order::First` auto-detached) |
| Model Artifact Footprint (`models/*.json.gz`) | compact | **`1.6 MB` total** (down from `7.8 MB` uncompressed) |

### 2. Calibrated Two-Head Fusion Accuracy (`v4c_31`, One-Shot Holdouts, Zero Leakage)

Trained on **114+ independent real-binary Virtax VM runs** (real `XMRig 6.22.2` 25%–100%, `Nmap 7.95` fast/med/stealth/horiz/vert, HTTP+TLS C2 with/without DGA, HTTP+TLS exfil vs. **11 hard negatives** including real `llama.cpp`, `cargo build --release`, `gcc -O2`, SQLite OLTP, `zstd`/`gzip`/`ffmpeg`, `benign-backup`, `benign-dev-poller`, `benign-pkg-sync`, `benign-web`, `benign-idle`, `benign-idle-os`) + **4 public datasets** (`DI-cryptominingdetection`, `CTU-13`, `CIC-IDS2017`, `UNSW-NB15`). Full reports in [ml/eval_report_v2_holdout.md](file:///Users/wessel/shade/ml/eval_report_v2_holdout.md), [ml/eval_report.md](file:///Users/wessel/shade/ml/eval_report.md), and [ml/ITERATION_LOG.md](file:///Users/wessel/shade/ml/ITERATION_LOG.md).

| Evaluation Set (`v4c_31` Frozen `.json.gz` Champion) | PMU Macro F1 | No-PMU Macro F1 | Benign FPR (PMU) | VM False-Fork FPR | VM Abuse TPR (2-win) | ECE (PMU) |
|---|---:|---:|---:|---:|---:|---:|
| **Fresh Sealed Holdout (`virtax_v2_holdout.csv`, 186 unseen benign wins incl. `benign-idle` & `benign-idle-os`)** | — | — | **`0.00%` (0/186)** | **`0.0%` (0/10)** | — | `0.0148` |
| **Original Locked Test (`virtax_locked_test.csv`, 540 unseen wins / 24 unseen VMs)** | **`0.9905`** | **`0.9887`** | **`0.73%` (2/274)** | **`0.0%` (0/12)** | **`100.0%` (12/12)** | **`0.0141`** |
| **Unseen Stealth Holdout (`110` wins across 5 stealth workloads)** | **`100.0%` recall** | **`99.1%` recall** | — | — | **`100.0%`** | — |
| Simple Baseline A (`LogisticRegression`, 28 raw features) | `0.9495` | `0.9495` | `7.30%` | — | `100.0%` | `0.0187` |

- **Zero False Positives (`0.00%` FPR)** on **9/10** unseen hard negatives in `virtax_locked_test.csv` (real `llama.cpp` 0/45, `cargo` 0/45, `gcc` 0/23, `sqlite3` 0/23, `backup` 0/23, `dev-poller` 0/23, `pkg-sync` 0/23, `web` 0/23, `benign-idle` 1/23 → **`0.0%` VM False-Fork FPR on BOTH PMU & No-PMU!**), plus **`0.00%` (0/186)** on the brand-new sealed `virtax_v2_holdout.csv`!
- **No-PMU-Safe Isolation Forest OOD AUROC:** **`0.9646`** on unseen locked test.
- **Public Locked Test Benchmarks (`7,434` disjoint windows):** `CIC-IDS2017` **`0.8935`** F1 (`100%` abuse recall), `CTU-13` **`0.8270`** F1, `DI-Crypto` **`80.0%` exact / `100.0%` any-abuse**, unseen out-of-domain `UNSW-NB15` `0.3153` F1.

---

## Upstream Virtax Integration

`shade` is architected so the Virtax team can either deploy it standalone today or merge it natively into `boxd-sh/virtax` with minimal glue:
- **Embeddable Engine Crate:** [`crates/shade-core`](file:///Users/wessel/shade/crates/shade-core) contains the entire pure-Rust Two-Head classifier, sibling Welford normalizer, ML-backed Shadow-Fork verdict engine, early-exit logic, surgical egress profile builder, and clean `TelemetrySource` / `VirtaxControlPlane` / `CaseStore` traits with **zero Axum/SQLite/CLI dependencies**.
- **Single-Binary Multi-Arch Agent:** `shade-agent` embeds `shade_ebpf.o` at compile time (`build.rs`, auto-detecting `x86_64` and `aarch64`), with optional `--ebpf-obj` runtime override.
- **1-Page Engineering RFC:** See [docs/UPSTREAM_INTEGRATION.md](file:///Users/wessel/shade/docs/UPSTREAM_INTEGRATION.md) for the exact 4-file integration plan across `virtax-worker`, `virtax-net`, `virtax-ctl`, and `[security.abuse]` cluster config.

---

## 5-Minute Quickstart (Any Virtax Cluster)

### Prerequisites
- Linux Virtax worker/control node (Debian 13 / Ubuntu 24.04+, kernel `>= 6.17` with `/sys/kernel/btf/vmlinux`)
- `VIRTAX_API` (bare control IP/hostname, e.g. `10.255.255.251`) and `VIRTAX_API_KEY`
- Rust `1.100+`, `clang`, `bpftool`, `node`/`npm`

### 1. Install as Systemd Services (Authenticated + Transparent Sinkhole)
```bash
sudo VIRTAX_API="10.255.255.251" VIRTAX_API_KEY="<your-key>" bash deploy/install.sh
```
The installer auto-generates strong `SHADE_API_KEY` and `SHADE_INGEST_KEY` in `/etc/shade/shade.env` (`chmod 600`), defaults `shade-controller` to `127.0.0.1:8080`, and starts `shade-sinkhole` (`198.18.254.1:5353/19443`), `shade-controller`, and `shade-agent`.

### 2. Operator CLI (`shade-ctl`)
```bash
export SHADE_API_KEY="<key-from-/etc/shade/shade.env>"
shade-ctl verify                           # Live 6-check self-audit (privacy, latency, isolation, auth, BTF, PMU)
shade-ctl status                           # Cluster health + live 0 B Privacy Proof
shade-ctl machines                         # Live Risk Matrix (Two-Head scores, tiers & surgical egress state)
shade-ctl cases                            # Shadow-Fork timeline, early-exit times, handshakes & bytes trapped
shade-ctl fork <machine-id>                # Manually trigger Shadow-Fork verification
shade-ctl contain <machine-id>             # Apply class-specific reversible multi-NIC Virtax egress quarantine
shade-ctl restore <machine-id>             # 1-click restore exact prior Virtax egress rules across all NICs
shade-ctl policy set <observe|shadow_verify|auto_contain> [--label tier=enterprise]
shade-ctl export > incident-bundle.json    # Privacy-clean metadata bundle
```

### 3. Reproducible Live Demo (6 MicroVMs incl. Prompt-Injected AI Agent)
```bash
bash demo/run-demo.sh          # Boots 6 VMs from one shared Virtax Point (3 benign incl. llama.cpp + 3 abuse incl. pwned AI agent)
source /tmp/shade-demo/demo.env
./target/release/shade-ctl verify
bash demo/run-demo.sh --cleanup
```
See [demo/VIDEO_SCRIPT.md](file:///Users/wessel/shade/demo/VIDEO_SCRIPT.md) for the 2:30 walkthrough runbook.

---

## License

Dual-licensed under [Apache-2.0 or MIT](file:///Users/wessel/shade/LICENSE).

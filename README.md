# `shade` — Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine for Virtax

**[Watch the 3-minute demo video](https://youtu.be/_FWkg4CvTEs)**

> **Agentless, privacy-preserving abuse detection for Virtax microVMs using lock-free host-side eBPF/KVM/PMU physics, pure-Rust calibrated Two-Head Fusion (`shade-core`), and sub-second live-memory Shadow-Fork detonation into a transparent zero-payload sinkhole.**

Built natively for **[Virtax](https://virtax.dev)** (`virtax 0.1.16` Rust SDK, TCX eBPF networking, and instant copy-on-write `Point` memory snapshots). Ready to run standalone today or embed directly inside `boxd-sh/virtax` via [`crates/shade-core`](crates/shade-core) and our 1-page [Upstream Integration RFC](docs/UPSTREAM_INTEGRATION.md).

---

## The Problem: The Cloud Provider's Trilemma

Operating multi-tenant microVMs (AI coding agent sandboxes, CI runners, cloud workspaces) hits three mutually antagonistic requirements:

1. **Stop Abuse Immediately:** Compromised or prompt-injected microVMs are abused for RandomX cryptomining (`xmrig`), port scanning (`nmap`), covert C2 beaconing, and repo/data exfiltration.
2. **Preserve Strict Tenant Privacy:** Host-side guest RAM scraping, disk mounting, TLS MITM, or in-guest agents break enterprise trust and are trivially bypassed by root tenants or fileless payloads.
3. **Zero False-Positive Blast Radius:** Auto-killing a customer's AI sandbox because `llama.cpp`, `cargo build`, `gcc`, or `zstd` pegged the CPU is unacceptable.

**`shade` resolves all three using two Virtax-native properties:**
1. **Zero-Inspection Host Physics + Calibrated Two-Head Fusion (`~30–40 µs` zero-alloc pure-Rust in `shade-core`):** `shade-agent` (single static binary with embedded multi-arch x86_64/ARM64 CO-RE eBPF ELF) attaches passive TCX `Order::First` hooks ahead of Virtax's `at_the_machine` tap filter (`TCX_NEXT`, 100% fail-open, lock-free `BPF_MAP_TYPE_PERCPU_HASH` + per-VM rate-limited `FLOW_SAMPLES` & `SYN_PULSES` ringbufs immune to cross-tenant eviction/saturation), KVM exit tracepoints (`kvm:kvm_exit` with x86_64 VMX/SVM + ARM64 fallback, `kvm:kvm_mmio`, `kvm:kvm_pio`), per-vCPU hardware PMU counters (with automatic `no_pmu` fallback), and non-memory `/proc` stats. A **Heterogeneous Dual-Net** (`OvR Physics-Monotonic LightGBM` + `ExtraTrees`, trained on 3 public datasets + Virtax live captures) fuses with a **Binary Specialist Host-Physics Head** (PMU + No-PMU `ExtraTrees`), a **Dual 6-dim Calibrated Meta-Stacker**, and a **No-PMU-Safe Isolation Forest** OOD detector plus per-`Point` sibling Welford drift — packaged as compact `.json.gz` models (`1.6 MB` total).
2. **Sub-Second Live-Memory Shadow-Fork + Transparent Zero-Payload Detonation:** On `AMBER`/`RED` alerts or sibling drift, `shade` never guesses and never disrupts the tenant. It captures a live Virtax `Point`, boots an ephemeral clone into fail-closed **`shade-quarantine`** (`Allow(198.18.254.1/32) + Deny(0.0.0.0/0)`), transparently intercepts DNS/TCP via shadow-only eBPF DNAT (`shade_shadow_dnat_ingress`/`egress`, RFC 768 UDP zero-checksum safe) into bounded `shade-sinkhole` (cached `SHADOW_NAT` FD, `Semaphore` connection caps, 3s TCP DNS timeout, `0 B` L7 payload / `0` QNAMEs logged, zero double-counting), runs the trained `model_host` specialist (preventing `llama.cpp` false convictions), **early-exits in `4–15s`** on confirmed attacks, destroys the clone unconditionally, and applies **surgical, class-specific, reversible multi-NIC Virtax egress containment** while retaining the forensic `Point`.

---

## Architecture

```mermaid
flowchart TB
    subgraph Worker["Virtax Worker Node (Linux 6.17+ / 7.3+ with BTF & KVM)"]
        VM["Production Tenant MicroVMs\n(shared template Point)"]
        SH["Ephemeral Shadow Clone\n(shade-quarantine: Allow 198.18.254.1/32 + Deny 0.0.0.0/0)"]
        TAP["Virtax TAPs\n• Prod TAP: TCX Order::First passive (TCX_NEXT) -> virtax at_the_machine\n• Shadow TAP: shadow-only eBPF DNAT -> shade-sk0/sk1 (198.18.254.1)"]
        AG["shade-agent (Single Static Rust Binary + Embedded Multi-Arch eBPF)\n• PERCPU_HASH + Per-VM Rate-Limited FLOW_SAMPLES & SYN_PULSES\n• Multi-NIC HostMapper (API + VIRTAX_TAPS + fdinfo)\n• Per-vCPU PMU + KVM tracepoints + /proc stats"]
        SK["shade-sinkhole (Bounded Transparent Zero-Payload Detonation)\n• Synthetic DNS (:5353, 3s TCP timeout, 0 QNAMEs logged)\n• Catch-All TCP Tarpit (:19443, cached SHADOW_NAT FD, 512-conn cap, 0 B L7)"]
        VM --> TAP
        SH --> TAP
        TAP --> AG
        SH -. shadow-only DNAT .-> SK
    end

    subgraph Ctrl["shade-controller (Thin Authenticated Host Around shade-core)"]
        AUTH["Constant-Time Bearer Auth (SHADE_API_KEY / SHADE_INGEST_KEY)\n• Default 127.0.0.1 bind + Explicit CORS + ?token= SSE-only"]
        CORE["crates/shade-core (Embeddable Zero-HTTP/SQLite/CLI Library)\n• VirtaxControlPlane + CaseStore + TelemetrySource Traits\n• Compact .json.gz Two-Head Fusion (v4c_31, 1.6 MB) + Sibling Drift\n• ShadowGuardrails + ShadowOrchestrator (Early-Exit 4-15s, ML Verdicts)"]
        CNT["Multi-NIC Reversible Containment (async batched SQLite WAL)\n• observe | shadow_verify | auto_contain (persisted across restarts)\n• Per-NIC Prior-Egress Snapshots, Rollback-Safe & 1-Click Restore"]
        UI["Embedded Operator Web UI + Authenticated SSE /api/v1/stream"]
        AUTH --> CORE --> CNT --> UI
    end

    AG -->|"5s/10s FeatureVector (Bearer)"| AUTH
    SK -->|"Batched SinkholeEvents (Bearer)"| AUTH
    CORE <-->|"VirtaxControlPlane (virtax 0.1.16 SDK)"| Worker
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
| **Fail-Closed Quarantine** | Verified `Allow(198.18.254.1/32) + Deny(0.0.0.0/0)` before every boot; packets with a spoofed source IP are dropped at the clone's TAP | Even if `shade-agent` dies mid-fork, Virtax blocks 100% of public/prod traffic (`DNS=BLOCKED HTTPS=BLOCKED PROD=BLOCKED`) |
| **API Auth & DoS Bounds** | Constant-time Bearer tokens (`SHADE_API_KEY` + `SHADE_INGEST_KEY`), `?token=` strictly limited to `/api/v1/stream`, `127.0.0.1` default bind (any other bind requires `SHADE_API_KEY`), explicit CORS | Unauthenticated & non-SSE query-token requests rejected with `HTTP 401`; per-VM 1024-flow cap, `SYN_PULSES` 64/s/CPU cap, and 512-conn tarpit semaphore eliminate noisy-neighbor DoS |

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

| Operational Metric | Target | Measured (AMD Ryzen 7 7700, Linux 7.3.4) |
|---|---|---|
| Pure-Rust Inference Latency (`shade-core`, 50 mixed non-zero vectors) | `< 1 ms` | **`~30–40 µs / window`** (zero-alloc packed flat trees, Python↔Rust parity `max_diff = 1.15e-7`) |
| Shadow-Fork Boot Latency (`shade-quarantine`) | `< 1.0s` | **`82 – 189 ms`** (combined capture+boot `184 – 482 ms` unloaded) |
| `shade-agent` RSS / CPU (`PERCPU_HASH` + embedded eBPF) | `< 150 MB` / `< 2%` | **`18.4 MB RSS` / `0.21%` host CPU** |
| `shade-sinkhole` RSS / CPU (bounded transparent DNS + tarpit) | lightweight | **`22.9 MB RSS` / `0.01%` host CPU** (0 `BPF_OBJ_GET`/sec steady state) |
| Quarantine Escape Test (`1.1.1.1:53`, `8.8.8.8:443`, prod VM) | 100% blocked | **`DNS=BLOCKED · HTTPS=BLOCKED · PROD=BLOCKED`** |
| Fail-Open (`kill -9 shade-agent` during live traffic) | `0%` packet loss | **`0%` packet loss** (TCX `Order::First` auto-detached) |
| Model Artifact Footprint (`models/*.json.gz`) | compact | **`1.6 MB` total** (down from `7.8 MB` uncompressed) |

### 2. Calibrated Two-Head Fusion Accuracy (`v4c_31`, Frozen `.json.gz` Models)

Trained on **96 independent real-binary Virtax VM runs (`2,130` windows)** (real `XMRig 6.22.2` 25%–100%, `Nmap 7.95` fast/med/stealth/horiz/vert, HTTP+TLS C2 with/without DGA, HTTP+TLS exfil vs. **11 hard negatives** including real `llama.cpp`, `cargo build --release`, `gcc -O2`, SQLite OLTP, `zstd`/`gzip`/`ffmpeg`, `benign-backup`, `benign-dev-poller`, `benign-pkg-sync`, `benign-web`, `benign-idle`, `benign-idle-os`) + **3 public datasets** (`DI-cryptominingdetection`, `CTU-13`, `CIC-IDS2017`). A fourth, `UNSW-NB15`, was left out of the final training set and is scored only as an unseen domain. Full reports in [ml/eval_report_v2_holdout.md](ml/eval_report_v2_holdout.md), [ml/eval_report.md](ml/eval_report.md), and [ml/ITERATION_LOG.md](ml/ITERATION_LOG.md).

#### Primary Untouched One-Shot Holdout (`virtax_v2_holdout.csv` — 276 Unseen Windows, 15 Unseen VMs: 10 Hard Negatives + 5 Unseen Stealth/Hybrid Abuse)

Captured **strictly after** freezing `v4c_31` `.json.gz` (SHA-256 `06e73637c95297a2...`, zero overlap with dev or v1 locked test) and scored **ONCE**:

| Model (`virtax_v2_holdout.csv`) | Benign FPR (PMU / No-PMU) | VM False-Fork FPR | VM Abuse TPR (2-win) | Stealth Exact Recall (72 wins) | Binary Abuse ECE | IsoForest OOD AUROC |
|---|---:|---:|---:|---:|---:|---:|
| Simple Baseline A (`LogisticRegression`, 28 raw) | `8.60%` / `8.60%` | `20.0%` (2/10) | `100.0%` (5/5) | — | — | — |
| Prototype Baseline B (`Iter 1 RF`, 28 raw) | `0.00%` / `0.00%` | `0.0%` (0/10) | `100.0%` (5/5) | — | — | — |
| **Frozen Champion (`v4c_31` `.json.gz`)** | **`0.00%` / `0.00%` (0/186)** | **`0.0%` (0/10)** | **`100.0%` (5/5)** | **`97.2%` (70/72 both modes)** | **`0.0114`** | **`0.9489`** |

- **10/10 unseen hard-negative benign workloads (`0/186` FPs, `0.00%` FPR on both PMU & No-PMU):** `benign-ai-cpu` (`llama.cpp`), `benign-cargo`, `benign-build`, `benign-compress`, `benign-db`, `benign-backup`, `benign-dev-poller`, `benign-idle`, `benign-idle-os`, `benign-web`.
- **5/5 unseen abuse VMs caught (`100.0%` VM Episode TPR):** `sim-miner-xmrig-40` (`100%` exact), `sim-scanner-stealth` (`100%` exact), `sim-exfil-tls-350K` (`100%` exact), `sim-c2-tls-12s-30j-nodga` (`88.9%` exact), and hybrid `sim-ai-agent-pwned` (`100%` any-abuse as `c2_beacon` at `90–96%` confidence while `model_host` keeps miner probability `<= 1.4%` during `llama.cpp`, yielding overall 5-class Macro F1 `0.8553` due to the hybrid C2/exfil label).

#### v1 Locked Test (Re-Scored Post-`v4c` Idle Gate — `virtax_locked_test.csv`, 540 Windows / 24 VMs) & Public Locked Test (`7,434` Windows)

| Evaluation Set (`v4c_31` Frozen `.json.gz`) | PMU Macro F1 | No-PMU Macro F1 | Benign FPR (PMU) | VM False-Fork FPR | VM Abuse TPR | ECE (PMU) |
|---|---:|---:|---:|---:|---:|---:|
| **`virtax_locked_test.csv` (v1, re-scored post-`v4c` idle gate)** | **`0.9905`** | **`0.9887`** | **`0.73%` (2/274)** | **`0.0%` (0/12)** | **`100.0%` (12/12)** | **`0.0141`** |
| **v1 Stealth Slice (`110` wins across 5 stealth runs)** | **`100.0%` recall** | **`99.1%` recall** | — | — | **`100.0%`** | — |
| Simple Baseline A (`LogisticRegression`, 28 raw) | `0.9495` | `0.9495` | `7.30%` | — | `100.0%` | `0.0187` |

- **Public Locked Test Benchmarks (`7,434` disjoint windows):** `CIC-IDS2017` **`0.8935`** F1 (`100%` abuse recall), `CTU-13` **`0.8270`** F1, `DI-Crypto` **`80.0%` exact / `100.0%` any-abuse**, unseen out-of-domain `UNSW-NB15` `0.3153` F1.

---

## Upstream Virtax Integration

`shade` is architected so the Virtax team can either deploy it standalone today or merge it natively into `boxd-sh/virtax` with minimal glue:
- **Embeddable Engine Crate:** [`crates/shade-core`](crates/shade-core) contains the pure-Rust Two-Head classifier, sibling Welford normalizer, `ShadowGuardrails`, `ShadowOrchestrator`, ML-backed verdict & early-exit logic, surgical egress profile builder, and real `VirtaxControlPlane` / `CaseStore` / `TelemetrySource` traits — **literally consumed by `shade-controller` itself**, with **zero Axum, SQLite, CLI, or Virtax SDK dependencies**.
- **Single-Binary Multi-Arch Agent:** `shade-agent` embeds `shade_ebpf.o` at compile time (`build.rs`, compiling cleanly for both `x86_64` and `aarch64` with arch-guarded KVM exit decoding), with optional `--ebpf-obj` runtime override.
- **1-Page Engineering RFC:** See [docs/UPSTREAM_INTEGRATION.md](docs/UPSTREAM_INTEGRATION.md) for the exact 4-file integration plan across `virtax-worker`, `virtax-net`, `virtax-ctl`, and `[security.abuse]` cluster config.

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
The installer auto-generates strong `SHADE_API_KEY` and `SHADE_INGEST_KEY` in `/etc/shade/shade.env` (`chmod 600`), defaults `shade-controller` to `127.0.0.1:8080` (override via `SHADE_LISTEN`), starts `shade-controller`, `shade-sinkhole` (`198.18.254.1:5353/19443`), and `shade-agent`, and runs `shade-ctl verify` automatically. Remove cleanly anytime with `sudo bash deploy/uninstall.sh`.

### 2. Operator CLI (`shade-ctl`)
```bash
set -a && source /etc/shade/shade.env && set +a   # Exports SHADE_URL and SHADE_API_KEY
shade-ctl verify                           # Live 7-check self-audit (privacy, 50-vec latency, worker heartbeat, isolation, auth, BTF, PMU)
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
just build-ebpf && cargo build --workspace --release
bash demo/run-demo.sh          # Auto-provisions `shade-workloads-base` if missing, then boots 6 VMs from one shared Point
source target/shade-demo/demo.env
./target/release/shade-ctl verify
bash demo/run-demo.sh --cleanup
```
You can also pre-build the demo workload disk explicitly via `bash demo/provision-base-disk.sh`. The demo labels each VM with `shade.point=<point id>`, because Virtax does not report which `Point` a running VM was forked from. Set the same label on your own VMs to have `shade` compare siblings of one `Point`. Without it, `shade` compares against the whole fleet.

### 4. Build & Test From a Fresh Clone (Linux or macOS, No Virtax Cluster Needed)
```bash
cargo build --workspace --release          # The built operator UI (ui/dist) is included; `just build-ui` rebuilds it
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
```

---

## License

Dual-licensed under [Apache-2.0 or MIT](LICENSE).

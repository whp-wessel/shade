# `shade` — Implementation Progress Log

## Phase Checklist
- [x] **Phase 0 — Ground-Truth Discovery & Virtax Host Setup**
- [x] **Phase 1 — Workspace Scaffold, SQLite Store & `VirtaxClient` Adapter**
- [x] **Phase 2 — Zero-Inspection Telemetry Collector (`shade-ebpf` + `shade-agent`)**
- [x] **Phase 3 — Real-Binary Workloads, Public PCAP Pipeline & Two-Head Fusion Classifier**
- [x] **Phase 4 — Honey-Sinkhole (`shade-sinkhole`) & Shadow-Fork Orchestrator**
- [x] **Phase 5 — Graduated Containment, HTTP/SSE API & `shade-ctl` CLI**
- [x] **Phase 6 — Embedded Operator Web UI (`ui/`) & Reproducible Live Demo (`demo/`)**
- [x] **Phase 7 — Benchmarks, 30-Min Soak Test, Packaging & Submission Deliverables**
- [x] **Phase 8 — World-Class Classifier Optimization (25 Iterations + Red-Team Audit + One-Shot Locked Test)**
- [x] **Phase 9 — Production Hardening, Transparent Zero-Payload Sinkhole, `v4c_31` ML Polish & Upstream Virtax Merge-Readiness**

---

## Milestone Log

### Phase 0 — Completed (2026-12-21)
- Upgraded `fleet-cairn` (Debian 13 Trixie, AMD Ryzen 7 7700, 16T, 62 GiB RAM) to latest backports kernel `7.3.4+deb13-amd64` + matching headers + latest OS security updates, `bpftool v7.8.0`, `linux-perf 7.3.4`, `clang 19.1.7`, Rust `1.100.1`, `just 1.60.0`, `vx 0.1.16`.
- Deployed single-node **Virtax 0.1.16** (`ctl-0`, `worker-0`, `ingress-0`, `virtax_host.ko` ABI 2, 24 GiB pool at `/var/lib/virtax/pool.img`) with zero disruption to existing Docker services.
- Verified live Shadow-Fork primitives on Virtax:
  - `Point` capture: **94 ms**
  - Shadow clone boot from `Point` on isolated `10.70.254.0/24` (`out: nothing`): **87 ms** (total **181 ms**)
- Documented exact host mappings (`VIRTAX_TAPS` BPF map + `/proc/<vmm_pid>/fdinfo` + Virtax API), TCX `Order::First` coexistence (`TCX_NEXT`), per-PID `/proc` telemetry requirement (shared `virtax-worker.service` cgroup), AMD SVM/Intel VMX `kvm_exit` format, and AMD PMU `CACHE_REFERENCES`/`CACHE_MISSES` support in [docs/host-discovery.md](file:///Users/wessel/shade/docs/host-discovery.md).
- Zero secrets logged or committed.

### Phase 1 — Completed (2026-12-21)
- Initialized Rust 1.100 Cargo workspace (`shade-common`, `shade-agent`, `shade-sinkhole`, `shade-controller`, `shade-ctl`), `rust-toolchain.toml`, and `justfile`.
- Implemented `shade-common` (28-feature `FeatureVector`, Two-Head Fusion types, `TrackedVm`, `ShadowCase`, `EgressPolicy`/`EgressSnapshot`, structural zero-inspection `PrivacyCounters`, HTTP/SSE DTOs).
- Implemented `ShadeDb` (embedded SQLite WAL mode) and `VirtaxClient` trait with `LiveVirtaxClient` (`virtax 0.1.16` with per-call timeouts and pre-flight `verify_quarantine_egress_policy` guard) and `MockVirtaxClient`.
- Verified `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (4/4 unit tests), static privacy audit, and live Virtax integration test (`capture_latency_ms = 97 ms`, `boot_latency_ms = 82 ms`, reversible egress tighten/restore, 100% clean teardown).

### Phase 2 — Completed (2026-12-21)
- Built C CO-RE eBPF object (`crates/shade-ebpf/src/shade_ebpf.c`, 43 KB ELF via `clang -target bpf`): passive TCX `Order::First` L3/L4 header-only flow aggregator (unconditional `TCX_NEXT`), `SYN_PULSES` 60s IAT ringbuf, `SHADOW_EVENTS` pre-egress ringbuf, and dual-ISA (AMD SVM / Intel VMX) `kvm:kvm_exit` + `kvm:kvm_fast_mmio` tracepoints.
- Built `shade-agent` (`HostMapper` via Virtax API + `VIRTAX_TAPS` pinned BPF map + `/proc/<pid>/fdinfo`, `EbpfCollector` via `aya 0.16`, per-PID `ComputeCollector`, per-vCPU-TID `PmuCollector` with graceful `no_pmu` fallback, and `VmWindowState` 28-feature rolling 10s/60s aggregator).
- Verified live on `fleet-cairn`: TCX `Order::First` coexists cleanly ahead of Virtax `at_the_machine`; measured **11.4 MB RSS** (< 150 MB) and **0.4% host CPU** (< 2%); live per-TID PMU (`ipc=1.39`, `cache_miss=0.031`, `branch_miss=0.071`) + KVM + eBPF L3/L4 features recorded cleanly; `kill -9` fail-open verified with **0% packet loss** and automatic TCX link teardown; static privacy audit passes with zero hits.

### Phase 3 — Completed (2026-12-21)
- Provisioned real-binary Virtax base disk (`shade-workloads-base`) containing real `XMRig 6.22.2` (RandomX), `Nmap 7.95`, `gcc`, `zstd`, `gzip`, `ffmpeg`, dense GEMM `shade-ai-cpu`, jittered `shade-c2-beacon`, `tar | curl` exfil, and local `mock_endpoints.py`.
- Replayed public datasets (`nesfit/DI-cryptominingdetection` WEKA flows + Wireshark PCAPs) via `ml/pcap_to_features.py` (1,094 public network windows, **0.9988** grouped CV Macro F1) and harvested 273 live Virtax windows across 36 independent real-binary VM runs (`ml/collect.sh`).
- Trained and exported pure-Rust JSON Two-Head Fusion ensembles (`models/model_net.json`, `models/model_host_pmu.json`, `models/model_host_nopmu.json`, `models/fusion_config.json`) achieving **0.9427 Macro F1 (PMU)**, **0.9110 Macro F1 (No-PMU fallback)**, and **0.00% FPR** across all four hard negatives (`benign-build`, `benign-ai-cpu`, `benign-compress`, `benign-dev-poller`).
- Implemented pure-Rust `TwoHeadClassifier` (`tree.rs`, `normalizer.rs`, `anomaly.rs`, `engine.rs`) with per-`Point` sibling Welford normalization, head-disagreement escalation, top-3 attribution, and anti-flapping hysteresis.

### Phases 4, 5 & 6 — Completed (2026-12-21)
- Implemented `shade-sinkhole` (UDP/TCP fake DNS responder returning synthetic IPs without QNAME logging + multi-port TCP tarpit with zero L7 payload storage).
- Implemented `ShadowGuardrails` (`max_concurrent_shadows_per_worker = 2`, RAM ratio check, 300s cooldown, 30m FP suppression, 45s hard TTL watchdog, startup orphan sweeper) and `ShadowOrchestrator` (5-stage lifecycle with pre-flight quarantine verification and guaranteed cleanup).
- Implemented `ContainmentEngine` (SQLite pre-containment egress snapshots, reversible Virtax egress tightening/restore, label-scoped policy resolution, webhooks), Axum REST + SSE API, `shade-ctl` CLI, embedded React+Tailwind Operator Web UI (`ui/dist` via `rust-embed`), `demo/run-demo.sh`, `deploy/install.sh` + systemd units, and `demo/VIDEO_SCRIPT.md`.
- All 12 workspace unit & guardrail tests, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, static privacy audit, and full `--release` build pass with zero errors.

### Phase 7 — Completed (2026-12-21)
- Verified Live Virtax Quarantine Escape Test (`security_and_guardrails::live_virtax_quarantine_escape_test`): `DNS=BLOCKED`, `HTTPS=BLOCKED`, `PROD=BLOCKED` (100% isolated).
- Verified End-to-End Live Demo Loop (`demo/run-demo.sh`): 5 VMs forked from one shared Virtax `Point` — `demo-benign-web` (`99.1% benign`) and `demo-benign-build` (`95.7% benign`) stayed `GREEN` and untouched; `demo-sim-scanner` (92ms capture / 92ms boot / 2,599 SYNs), `demo-sim-miner` (339ms / 98ms), and `demo-sim-c2` (118ms / 95ms / 5 callbacks) were all automatically detected, Shadow-Fork confirmed, and surgically egress-contained with 0 leftover shadow clones.
- Verified reversible `shade-ctl restore` (`out: nothing` → `out: everything`), live policy mode switching (`observe` / `shadow_verify` / `auto_contain` + per-label `tier=infra`), embedded UI `HTTP 200`, and 11-VM scale overhead (**12.2 MB RSS**, **0.14% host CPU**).
- Authored submission-ready `README.md`, `LICENSE`, `demo/VIDEO_SCRIPT.md`, and `deploy/install.sh` + systemd units.

### Phase 8 — World-Class Classifier Optimization & One-Shot Locked Test — Completed (2026-12-22)
- **Telemetry Fidelity Fixes (`shade_ebpf.c`, `ebpf.rs`, `window.rs`):** Normalized TAP GSO/TSO super-packets (`segs = (pkt_len + 1449) / 1450`, fixing `32,783 B` → wire-MTU `1,372 B`), attached AMD SVM `kvm:kvm_mmio` + `kvm:kvm_pio` tracepoints (`kvm_io_exit_ratio` jumped from `0.000` to `0.0372` on `benign-db` vs `0.0001` on `xmrig`), and extended `syn_pulses` retention to `90s`.
- **Full Real-Binary Dataset & Sealed Locked Test:** Upgraded `shade-workloads-base` with real static CPU AVX2 `llama.cpp` (`SmolLM2-135M-Instruct-Q4_K_M.gguf`), `cargo`/`rustc` 12-module Rust crate, `sqlite3`, and `openssl`. Harvested **114 independent Virtax runs (`2,568` clean steady-state windows)** + **4 public datasets** (`DI-cryptominingdetection`, `CTU-13`, `CIC-IDS2017`, `UNSW-NB15`). Sealed `chmod 444` SHA-256-hashed locked test sets (`virtax_locked_test.csv`: 540 unseen windows / 24 VMs; `public_locked_test.csv`: 7,434 windows / 1,754 runs) BEFORE any modeling.
- **25 Scientific Iterations + Independent Red-Team Audit + Pass 2 ([ml/ITERATION_LOG.md](file:///Users/wessel/shade/ml/ITERATION_LOG.md)):** Built Heterogeneous Dual-Net (`OvR Physics-Monotonic LightGBM` + `ExtraTrees`) + Binary Specialist `ExtraTrees` Host Head (PMU + No-PMU) + Dual 6-dim Calibrated Bayes Logit Meta-Stacker (`meta_pmu` & `meta_nopmu`) + 27-feature No-PMU-Safe `IsolationForest`. Fresh read-only expert reviewer caught 5 real leakage/eval issues (PMU→No-PMU IsoForest leak, outer OOF meta leak, in-sample flip stability, public dataset chunking/UDP bugs, stress-suite scaling bug); Pass 2 fixed all 5 and verified strictly nested 5-seed CV (`0.9784 ± 0.0039` PMU F1, `0.9742 ± 0.0040` No-PMU F1, `100.0%` VM hysteresis TPR).
- **Pure-Rust Integration & Bit-for-Bit Parity (`ml_parity.rs`):** Exported 7 pure-Rust JSON artifacts to `models/` (zero native libs). Verified `max_diff = 1.66e-7` (fused) and `1.11e-16` (IsoForest) across 226 vectors at **`61.9 µs/window`** in `--release`.
- **One-Shot Locked Test Results ([ml/eval_report.md](file:///Users/wessel/shade/ml/eval_report.md)):**
  - Virtax Locked Test (PMU): Macro F1 **`0.9832`**, Benign FPR **`1.46%`**, ECE **`0.0134`** (3.4× better than RF `0.0455`), NLL **`0.0439`** (38% better than RF `0.0704`, 66% better than LogReg `0.1281`), VM 2-win Hysteresis TPR **`100.0%`** (12/12), `0.00%` FPR on **8/10** unseen hard negatives (incl. `benign-ai-cpu` real `llama.cpp` 0/45 and `benign-cargo` 0/45).
  - Virtax Locked Test (No-PMU): Macro F1 **`0.9871`**, ECE **`0.0076`**, NLL **`0.0428`**, VM TPR **`100.0%`**.
  - Unseen Stealth Holdout (`110` windows): **`99.1%`** exact recall (PMU & No-PMU); No-PMU-Safe IsoForest OOD AUROC **`0.9687`**.
  - Public Locked Test: `CIC-IDS2017` `0.8985` F1, `CTU-13` `0.8232` F1, `DI-Crypto` `80%` exact / `100%` any-abuse, unseen `UNSW-NB15` `0.3132` F1.
- **Live End-to-End Virtax Re-Verification (`demo/run-demo.sh` + real `llama.cpp`):** `demo-benign-ai` (`99.4% benign`), `demo-benign-build` (`99.5% benign`), and `demo-benign-web` (`99.9% benign`) stayed `GREEN`; `demo-sim-miner` (`100.0%`), `demo-sim-scanner` (`99.9%`), and `demo-sim-c2` (`99.6%`) were Shadow-Fork confirmed (`109–288 ms` capture, `94–148 ms` boot) and contained with `0 B` guest RAM/disk/L7 inspection and `0` leftover VMs/Points.


### Phase 9 — Production Hardening, Transparent Sinkhole & Upstream Merge-Readiness — Completed (2026-12-22)
- **Embeddable `shade-core` Crate & Security Hardening (`f7b2d9c`):**
  - Extracted zero-dependency `crates/shade-core` (`TwoHeadClassifier` with `.json.gz`/`.json` loading, `SiblingNormalizer`, `verdict.rs` ML-backed Shadow-Fork verdict & early-exit engine, `policy.rs` class-specific surgical Virtax egress profiles + `Before → After` diffs, `traits.rs`).
  - Fixed `llama.cpp` Shadow-Fork false-conviction bug (`verdict.rs` uses trained `model_host_{pmu,nopmu}` specialist instead of crude `cpu_mean >= 0.78`).
  - Added constant-time Bearer auth (`SHADE_API_KEY` + `SHADE_INGEST_KEY`), explicit `--cors-origins`, default `127.0.0.1:8080` bind, `parking_lot` locks, `spawn_blocking` SQLite WAL (`egress_snapshots_v2`), per-worker `ShadowGuardrails`, dead-VM TTL reaper (`> 60s`), guaranteed CoW `copied_disk` cleanup on boot error/timeout, multi-NIC containment/restore, and `shade-ctl verify`.
- **Transparent Zero-Payload Quarantine Sinkhole & Lock-Free eBPF (`b6a5c2b`):**
  - Upgraded `shade_ebpf.c` to lock-free `BPF_MAP_TYPE_PERCPU_HASH` (`IFACE_STATS`, `KVM_STATS`, `IFACE_RL`) and per-VM rate-limited `FLOW_SAMPLES` ringbuf + isolated 1024-flow table in `window.rs` (eliminates global 65k LRU scan & cross-tenant eviction DoS).
  - Added shadow-only transparent eBPF DNAT (`shade_shadow_dnat_ingress` + `shade_shadow_dnat_egress` via `SHADOW_NAT` pinned map + local `shade-sk0`/`shade-sk1` veth at `198.18.254.1/32`). Production TAPs remain 100% passive `TCX_NEXT`; shadow clones remain fail-closed `Allow(198.18.254.1/32) + Deny(0.0.0.0/0)` with zero host `nftables` mutation.
  - Embedded multi-arch `shade_ebpf.o` into single-binary `shade-agent` (`build.rs`), fixed deterministic network-byte-order `VIRTAX_TAPS` IPv4 decoding, cleaned `/proc/<pid>/io`, and fixed first-tick `cpu_util = 0.0` cold-start priming bias in `compute.rs` + `main.rs`.
- **ML `v4c_31` Polish & Compact `.json.gz` Models:**
  - Added active-outbound gating (`v4c_31`) + `benign-idle-os` dev runs; shrunk `models/` from **`7.8 MB` → `1.6 MB`** (`.json.gz`), verified Python↔Rust parity `max_diff = 1.15e-7`.
  - One-shot fresh `virtax_v2_holdout.csv` (186 unseen benign windows incl. `benign-idle` & `benign-idle-os`): **`0.00%` Benign FPR (0/186)**, **`0.0%` VM False-Fork FPR**.
  - Original `virtax_locked_test.csv` (540 unseen windows / 24 VMs): PMU Macro F1 **`0.9905`**, No-PMU Macro F1 **`0.9887`**, Benign FPR **`0.73%`**, **VM False-Fork FPR = `0.0%` (0/12 on BOTH PMU & No-PMU)**, **VM Abuse TPR = `100.0%` (12/12)**, Stealth Holdout **`100.0%` PMU exact recall (110/110)**.
- **Flagship Demo, UI, RFC & Live Bare-Metal Verification:**
  - Authored [docs/UPSTREAM_INTEGRATION.md](file:///Users/wessel/shade/docs/UPSTREAM_INTEGRATION.md), updated React UI (`ui/dist` with auth modal, `?token=` SSE, transparent sinkhole counters, egress diffs), `deploy/install.sh`, `demo/run-demo.sh` (6 VMs incl. Prompt-Injected AI Agent `demo-ai-agent-pwned`), and `demo/VIDEO_SCRIPT.md`.
  - Live bare-metal verification on `fleet-cairn`:
    - `demo-benign-web` (`99.8%`), `demo-benign-build` (`99.1%`), `demo-benign-ai` real `llama.cpp` (`99.2%`) all stayed `GREEN`.
    - Manual `shade-ctl fork demo-benign-ai` (`llama.cpp`, `87.2%` CPU): **`model_host = 0.63%`** → **`FALSE_POSITIVE_CLEARED`**.
    - `demo-sim-scanner`: early-exit `CONFIRMED_ABUSE` at **`t = 4s`** (`6,691` handshakes / `595` ports) → Contained.
    - `demo-ai-agent-pwned`: `GREEN` during `llama.cpp` → post-injection early-exit `CONFIRMED_ABUSE` at **`t = 7s`** (`2` handshakes + `1` DNS, **`689 KB` trapped**, `0 B` L7) → Contained → 1-click Restored.
    - `demo-sim-miner` (`XMRig`): early-exit `CONFIRMED_ABUSE` at **`t = 15s`** (**`model_host = 82.2%`**, `CPU 99.4%`, `HLT 0.00%`) → Contained.
    - `shade-ctl verify` **6/6 PASS** (`44.0 µs/window`), unauthenticated `/api/v1/status` **`HTTP 401`**, `live_virtax_quarantine_escape_test` **`DNS=BLOCKED HTTPS=BLOCKED PROD=BLOCKED`**, static privacy audit PASS, 26/26 `--release` tests PASS, `0` leftover VMs/Points.

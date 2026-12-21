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

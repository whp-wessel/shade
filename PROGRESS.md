# `shade` — Implementation Progress Log

## Phase Checklist
- [x] **Phase 0 — Ground-Truth Discovery & Virtax Host Setup**
- [x] **Phase 1 — Workspace Scaffold, SQLite Store & `VirtaxClient` Adapter**
- [ ] **Phase 2 — Zero-Inspection Telemetry Collector (`shade-ebpf` + `shade-agent`)**
- [ ] **Phase 3 — Real-Binary Workloads, Public PCAP Pipeline & Two-Head Fusion Classifier**
- [ ] **Phase 4 — Honey-Sinkhole (`shade-sinkhole`) & Shadow-Fork Orchestrator**
- [ ] **Phase 5 — Graduated Containment, HTTP/SSE API & `shade-ctl` CLI**
- [ ] **Phase 6 — Embedded Operator Web UI (`ui/`) & Reproducible Live Demo (`demo/`)**
- [ ] **Phase 7 — Benchmarks, 30-Min Soak Test, Packaging & Submission Deliverables**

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

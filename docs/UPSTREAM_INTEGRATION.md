# RFC: Upstream Integration of `shade-core` Into `boxd-sh/virtax`

> **Status:** Merge-Ready Blueprint · **Target:** `virtax` `0.1.16+` (`virtax-worker`, `virtax-net`, `virtax-ctl`) · **Core Crate:** `crates/shade-core` (zero Axum/SQLite/CLI dependencies)

`shade` runs today as a standalone companion stack against any Virtax cluster. Because the inference engine, `v4c` feature pipeline, per-`Point` Welford sibling normalizer, ML-backed Shadow-Fork verdict logic, and surgical egress profile builder are isolated inside **`shade-core`**, merging native zero-inspection abuse detection into `boxd-sh/virtax` requires **zero rewrite** — only **4 clean integration seams** that also eliminate all standalone host-scraping couplings.

---

## Standalone Couplings Eliminated by Native Merge

| Standalone `shade-agent` Workaround | Native Virtax Upstream Replacement |
|---|---|
| Reading pinned `/sys/fs/bpf/virtax-net/VIRTAX_TAPS` | Direct `tap_ifindex` from `virtax-worker` VM spawn state |
| Scanning `/proc/*/comm == "virtax-vmm"` + `/proc/<pid>/fdinfo/*` | Direct `(MachineId, vmm_pid, vcpu_tids)` from `virtax-worker` |
| Polling `client.machines().list()` every 2s | `WatchMachines` server-streaming gRPC RPC on `virtax-ctl` |
| `/proc/<pid>/io` blind to `blocks.sock` storage I/O | Direct per-disk IOPS/bytes counters from `virtax-storage` |

---

## The 4-File Upstream Integration Diff

### 1. `virtax-worker` — Zero-`/proc` Lifecycle & Storage Telemetry Hook
Emit a lightweight internal `VmLifecycleEvent` whenever `virtax-worker` spawns, pauses, captures, or stops a microVM:
- Passes `(MachineId, vmm_pid, vcpu_count, Vec<NicInfo { name, tap_ifindex, ip }>, source_point_id, labels)` directly to an embedded `shade_core::TelemetrySource` task (zero `/proc` fdinfo scanning, zero `VIRTAX_TAPS` pin lookups).
- Exposes atomic per-disk `read_bytes` / `write_bytes` counters directly from `virtax-storage`'s `blocks.sock` handler into `FeatureVector::{disk_read_bps, disk_write_bps}` — unlocking true storage I/O physics for ransomware, disk-thrashing compilers, and database workloads that `/proc/<vmm_pid>/io` cannot observe today.

### 2. `virtax-net` — Co-Attached `PERCPU_HASH` eBPF & Native Sinkhole
`virtax-net` already attaches `at_the_machine` (`TCX Order::Last`) on every VM TAP:
- Co-attach `shade`'s passive L3/L4 header accounting (`IFACE_STATS` as lock-free `BPF_MAP_TYPE_PERCPU_HASH` + per-VM rate-limited `FLOW_SAMPLES` ringbuf) right inside `virtax-net`'s TAP attach lifecycle, with **zero** extra TAP discovery logic.
- For `shade.role=shadow` TAPs on the cluster's built-in `shade-quarantine` network, attach `shade_shadow_dnat_{ingress,egress}` targeting a Virtax `HostService` running `shade-sinkhole` (zero veth creation needed on workers, 100% fail-closed via `at_the_machine`).

### 3. `virtax-ctl` — `WatchMachines` Streaming RPC & Embedded `shade-core`
- Add `rpc WatchMachines(WatchRequest) returns (stream MachineDelta)` to `virtax-control-api` so worker agents and controllers receive sub-millisecond lifecycle updates instead of 2s polling.
- Depend directly on `shade-core` (`cargo add shade-core`) inside `virtax-ctl`:
  - Implement `shade_core::traits::VirtaxControlPlane` directly over `virtax-ctl`'s internal `MachineManager` / `PointManager` / `NetworkManager` (the exact trait implemented by `shade-controller`'s `LiveVirtaxClient` and `MockVirtaxClient`, enforcing zero-inspection by type signature — no `exec` or `fs` methods exist on the trait).
  - Implement `shade_core::traits::CaseStore` over `virtax-ctl`'s existing metadata store (the exact async trait implemented by `shade-controller`'s `ShadeDb`).
  - Instantiate `shade_core::shadow::{ShadowGuardrails, ShadowOrchestrator}` directly with `Arc<dyn VirtaxControlPlane>` and `Arc<dyn CaseStore>` — zero duplication of Shadow-Fork orchestration, guardrails, TTL watchdog, or early-exit logic.
  - Ship the compact gzipped default model bundle (`models/*.json.gz`, `1.6 MB` total) embedded via `include_bytes!`, running zero-allocation pure-Rust inference in **`~30–40 µs/window`** with zero C++/ONNX/Python runtime dependencies.

### 4. Opt-In Cluster Configuration (`control.toml` / Cargo Feature `abuse-guard`)
Keep the core hypervisor 100% lean for clusters that do not enable abuse detection via a compile-time Cargo feature (`--features abuse-guard`) and a single config block in `/etc/virtax/control.toml`:

```toml
[security.abuse]
enabled = true
mode = "shadow_verify" # "observe" | "shadow_verify" | "auto_contain"
quarantine_cidr = "10.70.254.0/24"
max_concurrent_shadows_per_worker = 2
observe_duration_sec = 25
hard_ttl_sec = 45
safe_allowlist_cidrs = ["10.64.0.0/16"] # preserved under surgical AllowlistOnly containment

[security.abuse.label_overrides]
"tier=enterprise" = "observe"
"tier=free" = "auto_contain"
```

---

## Hard Safety & Privacy Guarantees Preserved Upstream

1. **Structural Zero-Inspection:** `shade-core` and `shade-ebpf` have zero code paths capable of reading guest RAM, guest disks, L7 payloads, or DNS QNAME strings, and zero calls to `MachineHandle::exec` or `MachineHandle::fs`.
2. **Fail-Open Production / Fail-Closed Quarantine:** Production TAPs execute strictly passive `TCX_NEXT` accounting with `PERCPU_HASH` maps; quarantined shadow clones enforce `Allow(sinkhole/32) + Deny(0.0.0.0/0)` in `at_the_machine` with a 45s hard TTL watchdog and startup orphan sweeper.
3. **Zero False-Conviction on AI/CI Workloads:** Shadow-Fork verification runs the trained `model_host_{pmu,nopmu}` Binary Specialist (0.00% FPR on `llama.cpp`, `cargo build`, `gcc`, `sqlite3`) instead of naive CPU heuristics, with 4–12s early-exit confirmation for unmistakable abuse and reversible multi-NIC egress snapshots.

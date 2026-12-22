# AGENTS.md — Operating Instructions for `shade`

You are building **`shade`**, a Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine system for Virtax microVMs (Virtax Holiday Hackathon, deadline Jan 2, 23:59 CET).

## Source of Truth
1. **`README.md`** — Architecture, privacy guarantees, measured benchmarks, and quickstart. Read it completely before writing code. Feature names, threat classes, policy modes, and case phases are defined in `crates/shade-common/src/`.
2. **`docs/host-discovery.md`** — Generated in Phase 0 from the actual Virtax Linux host. Treat it as ground truth for Virtax SDK/CLI signatures, kernel/BTF/PMU capabilities, VMM PID/cgroup/TAP mapping, and nftables layout.
3. **`PROGRESS.md`** — Maintain a concise phase checklist and current blocker/status log here after every completed milestone.

---

## Hard Invariants (Never Violate)

### 1. Zero-Inspection Privacy Boundary
- NEVER read guest RAM (`/proc/<pid>/mem`, KVM memory regions, or memory dumps inside `Point`s).
- NEVER mount, open, hash, or read guest CoW block devices or filesystems.
- NEVER inspect or log L7 payloads (HTTP, TLS, SSH, Stratum payloads, or raw DNS QNAME strings in strict mode). eBPF reads ONLY Ethernet/IP/TCP/UDP headers (and DNS header flags/RCODE/counts).
- NEVER call `MachineHandle::exec`, `MachineHandle::fs`, or install any agent inside tenant VMs.

### 2. Fail-Open & Safety Guarantees
- All eBPF programs MUST be passive/read-only (`TC_ACT_OK` / `XDP_PASS` unconditionally). Killing `shade-agent` must never drop a packet or disrupt a VM.
- NEVER boot a shadow clone unless the `shade-quarantine` egress policy is verified to block all public internet CIDRs (`0.0.0.0/0`) and allow ONLY `shade-sinkhole`.
- EVERY shadow clone MUST carry labels `shade.role=shadow` and `shade.parent=<original_machine_id>`, obey `max_concurrent_shadows_per_worker`, and be destroyed by a hard 45s TTL watchdog and startup orphan sweeper.
- NEVER auto-destroy production tenant VMs. Containment is strictly reversible Virtax egress restriction (snapshot prior rules in SQLite before modifying).

### 3. Zero Secrets in Repo or Logs
- NEVER print, log, or commit `VIRTAX_API_KEY`, tokens, or private keys—including inside `docs/host-discovery.md`, SQLite exports, or test fixtures. Always mask env vars as `SET`/`UNSET`.

### 4. Architecture Discipline (What NOT to Add)
- Do NOT introduce Kafka, Redis, Postgres, ClickHouse, Docker Compose sprawl, or Python on the hot runtime path.
- Keep `shade-agent`, `shade-sinkhole`, `shade-controller`, and `shade-ctl` as clean Rust binaries; embed the React/Tailwind UI into `shade-controller` via `rust-embed`; store state in embedded SQLite (WAL mode).
- Use pure-Rust decision-tree JSON inference (`models/model_*.json`) so binaries compile cleanly without C++ ONNX shared-library friction.
- Never guess Virtax SDK types or host paths—inspect local docs, crate source, and live host output first.

---

## Execution Rules

All planned phases are complete (see `PROGRESS.md`). For every further change:
1. **Plan briefly** (files to create/edit and verification command).
2. **Implement cleanly** with small, cohesive modules and `VirtaxClient` trait abstraction (`LiveVirtaxClient` + `MockVirtaxClient`).
3. **Verify before committing**:
   - `cargo fmt --check`
   - `cargo clippy --workspace --all-targets`
   - `cargo test --workspace`
   - `cd ui && npm run build` after any UI change, and commit `ui/dist` with it, because `shade-controller` embeds it.
   - If the change affects behaviour on a real cluster, run `demo/run-demo.sh` and `shade-ctl verify` on a Virtax host, then `demo/run-demo.sh --cleanup`.
   - Run the privacy audit grep to confirm zero forbidden APIs/paths exist in `crates/shade-agent` and `crates/shade-ebpf`.
4. **Update `PROGRESS.md`** with what passed, measured latencies/metrics, and any host-specific caveats discovered.

### Static Privacy Audit Command (Run Before Every Commit)
```bash
! grep -rnE "MachineHandle::exec|MachineHandle::fs|/proc/.*/mem|process_vm_readv" crates/shade-agent crates/shade-ebpf
```

---

## Coding Conventions
- **Error Handling:** `anyhow` in binaries, `thiserror` in `shade-common` and library modules. Never `.unwrap()` on untrusted input, network/API responses, or eBPF map lookups.
- **Logging:** Structured `tracing` logs (`RUST_LOG=info,shade=debug`). Include `machine_id` and `case_id` spans.
- **Timeouts:** Every Virtax API call and subprocess invocation MUST have an explicit timeout.
- **Determinism:** Keep all simulated abuse workloads (`demo/workloads/`) 100% synthetic, safe, and pointed strictly at local/RFC-5737/sinkhole test addresses—never target real external hosts or real mining pools.

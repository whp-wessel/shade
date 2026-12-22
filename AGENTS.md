# AGENTS.md — Contributor & Agent Guidelines for `shade`

`shade` is a Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine system for Virtax microVMs.
Read [README.md](README.md) and [docs/UPSTREAM_INTEGRATION.md](docs/UPSTREAM_INTEGRATION.md) before making changes. Feature names, threat classes, policy modes, and case phases live in `crates/shade-common/src/`.

## Hard Invariants (Never Violate)

### 1. Zero-Inspection Privacy Boundary
- NEVER read guest RAM (`/proc/<pid>/mem`, `process_vm_readv`, KVM guest memory, or memory dumps inside `Point`s).
- NEVER mount, open, hash, or read guest CoW block devices or filesystems.
- NEVER inspect or log L7 payloads (HTTP, TLS, SSH, Stratum payloads, or raw DNS QNAME strings). eBPF reads ONLY Ethernet/IP/TCP/UDP headers (and fixed 12-byte DNS header flags/RCODE/counts).
- NEVER call `MachineHandle::exec` or `MachineHandle::fs` in `crates/shade-agent`, `crates/shade-ebpf`, or `crates/shade-core`, and never install agents inside tenant VMs.

### 2. Fail-Open & Isolation Safety
- Production VM eBPF programs (`shade_tc_ingress`, `shade_tc_egress`) MUST remain strictly passive/read-only (`TCX_NEXT` unconditionally). Killing `shade-agent` must never drop a packet or disrupt a VM.
- Transparent eBPF DNAT (`shade_shadow_dnat_{ingress,egress}`) MUST attach ONLY to `shade.role=shadow` TAPs.
- NEVER boot a shadow clone unless `verify_quarantine_egress_policy` confirms all public internet CIDRs (`0.0.0.0/0`) are denied and ONLY a single-host `/32` `shade-sinkhole` IP (or `Egress::Nothing`) is permitted.
- EVERY shadow clone MUST carry labels `shade.role=shadow` and `shade.parent=<original_machine_id>`, obey `max_concurrent_shadows_per_worker`, and be destroyed by the 45s hard TTL watchdog and startup orphan sweeper.
- NEVER auto-destroy production tenant VMs. Containment is strictly reversible Virtax egress restriction (snapshot prior rules in SQLite before modifying).

### 3. Zero Secrets & Clean Runtime Architecture
- NEVER log, print, or commit `VIRTAX_API_KEY`, `SHADE_API_KEY`, `SHADE_INGEST_KEY`, tokens, or private keys.
- Keep `shade-agent`, `shade-sinkhole`, `shade-controller`, and `shade-ctl` as self-contained Rust binaries with embedded SQLite WAL and embedded UI (`ui/dist` via `rust-embed`). Keep `crates/shade-core` free of HTTP, SQLite, CLI, and Virtax SDK dependencies.
- Use pure-Rust decision-tree `.json.gz` inference (`models/*.json.gz`) with zero C++/ONNX/Python runtime dependencies.

## Verification Checklist Before Committing

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
! grep -rnE "MachineHandle::exec|MachineHandle::fs|/proc/.*/mem|process_vm_readv" crates/shade-agent crates/shade-ebpf crates/shade-core
```

- After any UI change in `ui/`, run `cd ui && npm run build` and commit the updated `ui/dist`.
- Keep all simulated workloads in `demo/workloads/` 100% synthetic and pointed strictly at local/RFC-5737/sinkhole test addresses.
- Use `anyhow` in binaries, `thiserror` in library crates, explicit timeouts on all API calls and subprocesses, and structured `tracing` logs.

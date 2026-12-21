# Shade Phase 0 — Ground-Truth Host Discovery (`fleet-cairn`)

> Generated from live Virtax 0.1.16 worker/control plane on `fleet-cairn` (secrets strictly masked).

## 1. Host Environment & Kernel Capabilities

| Property | Measured Value |
|---|---|
| Hostname | `fleet-cairn` |
| OS | Debian GNU/Linux 13 (Trixie), fully upgraded (`apt-get upgrade`) |
| Kernel | `7.3.4+deb13-amd64` (`#1 SMP PREEMPT_DYNAMIC Debian 7.3.4-1~bpo13+1`) |
| CPU | Bare-metal AMD Ryzen 7 7700 8-Core (16 threads), AMD-V (`svm`) |
| RAM / Disk | 62 GiB RAM (~56 GiB available) / 79 GiB free on `/` (`/var/lib/virtax/pool.img` = 24 GiB sparse) |
| KVM Device | `/dev/kvm` (`crw-rw---- root kvm`) |
| Kernel BTF | `/sys/kernel/btf/vmlinux` (5.5 MB, CO-RE ready) |
| Cgroups | `cgroup2fs` (unified v2) |
| Virtax Host Module | `virtax_host.ko` built via `virtax-host-dkms_0.1.16_all.deb` (ABI 2) |

## 2. Build Toolchain Versions (`fleet-cairn`)

| Tool | Version |
|---|---|
| `rustc` / `cargo` | `1.100.1` (matches `virtax` crate `0.1.16` MSRV `1.100`) |
| `clang` / `llvm` | `Debian clang 19.1.7` (`clang -O2 -target bpf -g` verified producing 64-bit eBPF ELF) |
| `bpftool` | `v7.8.0` |
| `perf` (`linux-perf`) | `7.3.4-1~bpo13+1` |
| `just` | `1.60.0` |
| `vx` CLI | `0.1.16` |
| `node` / `npm` | `v24.24.0` / `11.21.3` |
| `python3` | `3.13.5` |

> **eBPF Toolchain Decision:** `clang -O2 -target bpf -g` produces clean CO-RE eBPF ELF objects natively on `fleet-cairn` in `< 0.2s` with zero `bpf-linker` LLVM build friction, and `aya` loads standard Clang BPF ELFs directly in pure Rust userspace. We commit to C CO-RE eBPF compiled by `clang` + `aya` userspace loader (`crates/shade-ebpf` + `crates/shade-agent`).

## 3. Virtax Cluster & API Ground Truth

- **Environment Variables (Masked):**
  - `VIRTAX_API`: `SET` (bare IP without scheme or port, e.g., `10.255.255.251` on-host or `65.108.47.36` externally — `vx` and `virtax` SDK reject `http://...:7400`!)
  - `VIRTAX_API_KEY`: `SET` (stored `0600` in `/root/.config/shade/virtax.env`, never logged or committed)
- **Single-Node Topology (`vx node list`):**
  - `ctl-0` (control, `10.255.255.251`, API `:7400`, console `:7480`)
  - `worker-0` (worker, `10.255.255.249`, `outside = eno1`, `pool = /var/lib/virtax/pool.img 24GiB`)
  - `ingress-0` (ingress, `10.255.255.250`, public ports `30000-32767`)
- **Host Networking Prerequisites Applied:**
  - `net.ipv4.conf.all.rp_filter = 2` (persisted in `/etc/sysctl.d/61-virtax-rpfilter.conf`)
  - `iptables -I DOCKER-USER -s 10.64.0.0/10 -j ACCEPT` and `RELATED,ESTABLISHED` return rule (non-invasive to existing Docker/nftables workloads)
- **Existing Host Port Note:** `127.0.0.1:8080` is occupied by an existing `java` process on `fleet-cairn`. `shade-controller` defaults to `0.0.0.0:8080` in code/docs and runs on `--listen 0.0.0.0:8480` on `fleet-cairn`.
- **Rust SDK (`virtax = "0.1.16"`):**
  - `Client::from_env().await`
  - `client.machines().list()`, `client.machines().create_oci(boot, size)`, `client.machines().create_from_point(boot_copy, point_id)`
  - `client.machine(&id).capture().wait().await`
  - `client.disks().copy(&point_boot_disk).wait().await`
  - `client.machine(&id).egress("eth0", Egress::Nothing | Egress::Everything | Egress::Rules(rules))`
  - `client.networks().create().name("shade-quarantine").range("10.70.254.0/24")` (custom ranges must lie within the cluster's `10.64.0.0/10` block)

### Live Phase 0 Shadow-Fork Latency Probe (Real Virtax `busybox:1.37`)
- **Live `Point` capture (`vx machine capture` + `wait`):** **`94 ms`**
- **Shadow Clone boot from `Point` on isolated `10.70.254.0/24` (`out: nothing`):** **`87 ms`**
- **Combined live-memory fork latency:** **`181 ms`**

## 4. Worker Host Artifact Mapping (`MachineId ↔ Guest IP ↔ TAP ↔ VMM PID`)

Live inspection of running `virtax-vmm` processes revealed exact, zero-guesswork host mappings:

1. **VMM Process Tree & Cgroups:**
   - Each microVM runs as a dedicated `/usr/local/bin/virtax-vmm --orders /run/virtax/vmm/vmm.<hex>.sock --storage /run/virtax/storage/blocks.sock` child of `virtax-worker`.
   - **Critical Finding:** All `virtax-vmm` processes share `/system.slice/virtax-worker.service` (NOT per-VM cgroups). Therefore, per-VM CPU, disk/storage I/O, and memory telemetry MUST be collected per-PID via `/proc/<vmm_pid>/stat`, `/proc/<vmm_pid>/io`, and `/proc/<vmm_pid>/smaps_rollup` (never shared cgroup totals, and NEVER `/proc/<vmm_pid>/mem`).
2. **Exact TAP Mapping (`bpftool net` + `/proc/<pid>/fdinfo` + Pinned BPF Map):**
   - Each VM's net device creates a host TAP named `virtax-x<7-hex>` (e.g., `virtax-x550e26d`).
   - `/proc/<vmm_pid>/fdinfo/*` contains `iff:\tvirtax-x550e26d`, directly mapping `vmm_pid ↔ tap_ifname`.
   - Virtax pins its tap-to-IP map at `/sys/fs/bpf/virtax-net/VIRTAX_TAPS` (`key: u32 ifindex`, `value: u32 ipv4`), directly mapping `tap_ifindex ↔ guest_ip`.
   - Virtax Control API (`machines().list()`) maps `guest_ip ↔ MachineId` (+ labels, `point`, `worker`, `phase`).
   - Joining these three read-only sources gives an exact, race-free `TrackedVm` record for every VM.

## 5. Virtax eBPF & nftables Layout (Zero-Collision Coexistence)

- **TCX Chain on VM TAPs (`bpftool net show`):**
  ```text
  virtax-x550e26d(34) tcx/ingress at_the_machine prog_id 157 link_id 11
  ```
  Virtax attaches `at_the_machine` using **TCX `Order::Last`** on `TcAttachType::Ingress`.
  - `shade-ebpf` attaches passively using **TCX `Order::First`** on both `Ingress` and `Egress`, unconditionally returning `TCX_NEXT` (`-1`).
  - Because `shade-ebpf` executes *before* Virtax's egress firewall (`at_the_machine`), `shade-agent` observes 100% of outbound packets from both production VMs and quarantined shadow clones (including blocked SYNs/reconnects), and killing `shade-agent` (`kill -9`) drops only its TCX link FD with **0% packet loss** and zero impact on Virtax's `Order::Last` link.
- **nftables:** Virtax maintains only its own `table ip virtax-net` (masquerade `out` chain on `eno1`). `shade` never touches `ip virtax-net` or pre-existing host/Docker nftables tables.

## 6. KVM Tracepoints & Hardware PMU Support

- **KVM Exit Tracepoint (`/sys/kernel/tracing/events/kvm/kvm_exit/format`):**
  - `offset 8`: `u32 exit_reason`
  - `offset 24`: `u32 isa` (`1` = Intel VMX, `2` = AMD SVM)
  - AMD SVM exit codes: `0x078` (`hlt`), `0x0a6` (`idle-halt`), `0x07b` (`io`), `0x400` (`npf`, nested page fault)
  - Intel VMX exit codes: `12` (`HLT`), `30` (`IO_INSTRUCTION`), `48` (`EPT_VIOLATION`)
  - Checking `isa` inside `shade_kvm_exit` supports both AMD and Intel hosts in one eBPF object.
- **Hardware PMU (`perf_event_open` on Ryzen 7 7700):**
  - Supported generic hardware events: `PERF_COUNT_HW_INSTRUCTIONS`, `PERF_COUNT_HW_CPU_CYCLES`, `PERF_COUNT_HW_CACHE_REFERENCES`, `PERF_COUNT_HW_CACHE_MISSES`, `PERF_COUNT_HW_BRANCH_INSTRUCTIONS`, `PERF_COUNT_HW_BRANCH_MISSES`.
  - Note: Generic `PERF_COUNT_HW_CACHE_LL` (`LLC-loads`/`LLC-load-misses`) returns `<not supported>` on Ryzen 7 7700, while `PERF_COUNT_HW_CACHE_REFERENCES` / `PERF_COUNT_HW_CACHE_MISSES` are fully supported (`27,054 / 106,473` in probe). `shade-agent`'s `pmu.rs` will probe `LLC` first and automatically fall back to `CACHE_REFERENCES`/`CACHE_MISSES` with `PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING` multiplexing normalization, and fall back cleanly to `pmu_available = false` (`model_host_nopmu.json`) when no hardware PMU is exposed.

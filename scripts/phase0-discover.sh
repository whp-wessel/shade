#!/usr/bin/env bash
set -euo pipefail

OUT_FILE="${1:-docs/host-discovery-raw.txt}"
mkdir -p "$(dirname "$OUT_FILE")"

section() {
  printf "\n============================================================\n"
  printf "## %s\n" "$1"
  printf "============================================================\n"
}

{
  echo "# Shade Phase 0 Host Discovery Raw Output"
  echo "Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  section "1. OS, Kernel, BTF, Cgroups"
  uname -a
  cat /etc/os-release 2>/dev/null | head -n 6 || true
  echo "--- BTF ---"
  ls -la /sys/kernel/btf/vmlinux 2>&1 || echo "NO BTF FOUND"
  echo "--- Cgroup version ---"
  stat -fc %T /sys/fs/cgroup/ 2>&1 || true
  echo "--- KVM device ---"
  ls -la /dev/kvm 2>&1 || echo "NO /dev/kvm"

  section "2. Hardware PMU & Perf Probe"
  which perf 2>&1 || echo "perf not installed"
  cat /proc/sys/kernel/perf_event_paranoid 2>&1 || true
  if command -v perf >/dev/null 2>&1; then
    perf stat -e instructions,cycles,LLC-loads,LLC-load-misses -- sleep 0.2 2>&1 || true
  fi
  echo "--- KVM Tracepoints ---"
  ls /sys/kernel/tracing/events/kvm 2>/dev/null | head -n 40 || \
    ls /sys/kernel/debug/tracing/events/kvm 2>/dev/null | head -n 40 || \
    echo "KVM tracepoints require root or tracefs mount"

  section "3. Build Toolchain"
  for bin in rustc cargo rustup clang llvm-strip bpftool bpf-linker node npm python3 just gcc pkg-config; do
    if command -v "$bin" >/dev/null 2>&1; then
      printf "%-12s : %s\n" "$bin" "$("$bin" --version 2>&1 | head -n 1)"
    else
      printf "%-12s : MISSING\n" "$bin"
    fi
  done
  echo "--- Rust toolchains ---"
  rustup toolchain list 2>&1 || true

  section "4. Virtax CLI & Environment (Secrets Masked)"
  echo "VIRTAX_API     : ${VIRTAX_API:-UNSET}"
  echo "VIRTAX_API_KEY : $([ -n "${VIRTAX_API_KEY:-}" ] && echo SET || echo UNSET)"
  if command -v vx >/dev/null 2>&1; then
    vx --version 2>&1 || true
    echo "--- vx --help ---"
    vx --help 2>&1 || true
    for sub in machine disk network point host service; do
      echo "--- vx $sub --help ---"
      vx "$sub" --help 2>&1 || true
    done
  else
    echo "vx CLI not found in PATH"
  fi

  section "5. Running Virtax Processes, Cgroups, TAPs & nftables"
  echo "--- Processes matching virtax/vmm/kvm ---"
  ps -eo pid,ppid,user,comm,args | grep -iE "virtax|vmm|cloud-hypervisor|firecracker|qemu|kvm" | grep -v grep || echo "None running"
  echo "--- Network Links ---"
  ip -br link show 2>&1 || true
  echo "--- Bridge Links ---"
  bridge link show 2>&1 || true
  echo "--- nftables Tables ---"
  nft list tables 2>&1 || echo "nft requires root or not installed"

  section "6. Host Resources"
  nproc
  free -h
  df -h /
} > "$OUT_FILE"

echo "Wrote raw discovery output to $OUT_FILE"

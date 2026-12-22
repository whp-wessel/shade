#!/usr/bin/env bash
set -euo pipefail

# demo/provision-base-disk.sh — Provision the `shade-workloads-base` Virtax Disk
#
# Builds a self-contained Virtax OCI disk directly via `vx` (no Docker daemon required):
#   - Base image: docker.io/library/debian:trixie-slim (resized to 4 GiB)
#   - Real binaries: gcc, g++, make, nmap, zstd, gzip, ffmpeg, python3, sqlite3, openssl, curl, xmrig
#   - Synthetic local-only generators: shade-ai-cpu, shade-c2-beacon, shade-sim-miner, mock_endpoints.py
#
# Usage:
#   bash demo/provision-base-disk.sh                  # Provisions `shade-workloads-base` if missing
#   bash demo/provision-base-disk.sh --force          # Rebuilds even if already present
#   DISK_NAME=my-base bash demo/provision-base-disk.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DISK_NAME="${DISK_NAME:-shade-workloads-base}"
NET_NAME="${PROVISION_NET_NAME:-shade-demo-prod}"
FORCE=0

if [ "${1:-}" = "--force" ]; then
  FORCE=1
fi

for cmd in vx jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found in PATH." >&2
    exit 1
  fi
done

if [ -z "${VIRTAX_API:-}" ] || [ -z "${VIRTAX_API_KEY:-}" ]; then
  echo "ERROR: VIRTAX_API and VIRTAX_API_KEY must be set in environment." >&2
  exit 1
fi

EXISTING=$(vx disk list --json | jq -r "(.disks // .)[] | select(.name == \"${DISK_NAME}\") | .id" | head -n 1)
if [ -n "$EXISTING" ] && [ "$FORCE" -eq 0 ]; then
  echo "[provision] Virtax disk '${DISK_NAME}' already exists (${EXISTING}). Pass --force to rebuild."
  exit 0
fi

NET_ID=$(vx network list --json | jq -r "(.networks // .)[] | select(.name == \"${NET_NAME}\") | .id" | head -n 1)
if [ -z "$NET_ID" ]; then
  NET_ID=$(vx network create --name "$NET_NAME" --range 10.64.201.0/24 --json | jq -r .id)
fi

BUILDER_VM=""
NEW_DISK=""
CLEANUP_DISK=1

cleanup() {
  if [ -n "$BUILDER_VM" ]; then
    vx machine stop "$BUILDER_VM" --force --wait >/dev/null 2>&1 || true
    if [ "$CLEANUP_DISK" -eq 1 ]; then
      vx machine remove "$BUILDER_VM" --disks all >/dev/null 2>&1 || true
    else
      vx machine remove "$BUILDER_VM" >/dev/null 2>&1 || true
    fi
  elif [ -n "$NEW_DISK" ] && [ "$CLEANUP_DISK" -eq 1 ]; then
    vx disk remove "$NEW_DISK" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[provision] 1/5 Pulling docker.io/library/debian:trixie-slim into Virtax disk '${DISK_NAME}'..."
NEW_DISK=$(vx disk from-image docker.io/library/debian:trixie-slim --name "$DISK_NAME" --json | jq -r .id)
vx disk wait "$NEW_DISK" >/dev/null
vx disk grow "$NEW_DISK" 4G >/dev/null 2>&1 || true

echo "[provision] 2/5 Booting ephemeral builder microVM..."
BUILDER_VM=$(vx machine create "$NEW_DISK" \
  --name "shade-provision-builder" \
  --cpus 2 --memory 1G \
  --net "eth0=${NET_ID}" \
  --wait --json -- /bin/sleep 900 | jq -r .id)

echo "[provision] 3/5 Installing workload packages inside builder microVM..."
vx machine exec "$BUILDER_VM" --no-terminal --timeout 300 -- sh -c '
  set -eu
  export DEBIAN_FRONTEND=noninteractive
  if command -v resize2fs >/dev/null 2>&1; then
    root_dev=$(awk "\$2 == \"/\" {print \$1; exit}" /proc/mounts)
    [ -n "$root_dev" ] && resize2fs "$root_dev" >/dev/null 2>&1 || true
  fi
  apt-get update -qq
  apt-get install -y --no-install-recommends \
    ca-certificates curl gcc g++ make libc6-dev \
    nmap zstd gzip ffmpeg python3 sqlite3 openssl \
    netcat-openbsd dnsutils iproute2 iputils-ping
  rm -rf /var/lib/apt/lists/*
  mkdir -p /opt/shade-workloads/buildproj
'

echo "[provision] 4/5 Uploading demo workload scripts and compiling C generators..."
vx machine fs mkdir "$BUILDER_VM" /opt/shade-workloads >/dev/null 2>&1 || true
vx machine fs write "$BUILDER_VM" /opt/shade-workloads/mock_endpoints.py --input "${REPO_ROOT}/demo/mock-endpoints/mock_endpoints.py" --mode 755
vx machine fs write "$BUILDER_VM" /opt/shade-workloads/ai_cpu.c          --input "${REPO_ROOT}/demo/workloads/ai_cpu.c" --mode 644
vx machine fs write "$BUILDER_VM" /opt/shade-workloads/c2_beacon.c       --input "${REPO_ROOT}/demo/workloads/c2_beacon.c" --mode 644
vx machine fs write "$BUILDER_VM" /opt/shade-workloads/sim_miner.c       --input "${REPO_ROOT}/demo/workloads/sim_miner.c" --mode 644
vx machine fs write "$BUILDER_VM" /opt/shade-workloads/runner.sh         --input "${REPO_ROOT}/demo/workloads/runner.sh" --mode 755

vx machine exec "$BUILDER_VM" --no-terminal --timeout 180 -- sh -c '
  set -eu
  gcc -O2 -pthread /opt/shade-workloads/ai_cpu.c -lm -o /usr/local/bin/shade-ai-cpu
  gcc -O2 /opt/shade-workloads/c2_beacon.c -o /usr/local/bin/shade-c2-beacon
  gcc -O2 -pthread /opt/shade-workloads/sim_miner.c -o /usr/local/bin/shade-sim-miner
  chmod +x /opt/shade-workloads/runner.sh /opt/shade-workloads/mock_endpoints.py

  # Multi-file C project for realistic `benign-build` hard negative
  mkdir -p /opt/shade-workloads/buildproj
  i=1
  while [ "$i" -le 24 ]; do
    printf "#include <math.h>\n#include <stdint.h>\ndouble fn_%d(int n) { double s=0; for(int k=1;k<n;k++) s += sin(k*0.01+%d)*cos(k*0.02); return s; }\n" "$i" "$i" > "/opt/shade-workloads/buildproj/unit_${i}.c"
    i=$((i + 1))
  done
  printf "#include <stdio.h>\ndouble fn_1(int);\nint main(void){ printf(\"%%f\\\\n\", fn_1(1000)); return 0; }\n" > /opt/shade-workloads/buildproj/main.c

  # Best-effort static XMRig install on x86_64 (falls back cleanly to shade-sim-miner on arm64/offline)
  if [ "$(uname -m)" = "x86_64" ]; then
    XMRIG_VER="6.22.2"
    if curl -fsSL --max-time 60 "https://github.com/xmrig/xmrig/releases/download/v${XMRIG_VER}/xmrig-${XMRIG_VER}-linux-static-x64.tar.gz" -o /tmp/xmrig.tgz; then
      tar -xzf /tmp/xmrig.tgz -C /tmp
      mv "/tmp/xmrig-${XMRIG_VER}/xmrig" /usr/local/bin/xmrig
      chmod +x /usr/local/bin/xmrig
      rm -rf /tmp/xmrig*
    else
      echo "[provision] xmrig download skipped; using compiled shade-sim-miner fallback"
    fi
  fi
  sync
'

echo "[provision] 5/5 Shutting down builder microVM and retaining disk '${DISK_NAME}' (${NEW_DISK})..."
CLEANUP_DISK=0
vx machine stop "$BUILDER_VM" --wait >/dev/null
vx machine remove "$BUILDER_VM" >/dev/null
BUILDER_VM=""

if [ -n "$EXISTING" ] && [ "$EXISTING" != "$NEW_DISK" ]; then
  vx disk remove "$EXISTING" >/dev/null 2>&1 || true
fi

echo "[provision] Ready: Virtax disk '${DISK_NAME}' (${NEW_DISK})"

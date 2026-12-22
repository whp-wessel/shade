#!/usr/bin/env bash
set -euo pipefail

# deploy/install.sh — Hardened 5-Minute Cluster Installer for shade on Virtax Nodes
#
# Usage:
#   sudo VIRTAX_API="10.255.255.251" VIRTAX_API_KEY="..." bash deploy/install.sh

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

if [ -z "${VIRTAX_API:-}" ] || [ -z "${VIRTAX_API_KEY:-}" ]; then
  echo "ERROR: Export VIRTAX_API and VIRTAX_API_KEY before running deploy/install.sh" >&2
  exit 1
fi

SHADE_LISTEN="${SHADE_LISTEN:-127.0.0.1:8080}"
SHADE_POLICY="${SHADE_POLICY:-shadow_verify}"
SHADE_SINKHOLE_IP="${SHADE_SINKHOLE_IP:-198.18.254.1}"
SHADE_DIR="/opt/shade"

echo "[install] Building shade eBPF (auto-arch), embedded UI, and single-binary Rust stack..."
if [ -f crates/shade-ebpf/src/shade_ebpf.c ]; then
  mkdir -p crates/shade-ebpf/target
  bpftool btf dump file /sys/kernel/btf/vmlinux format c > crates/shade-ebpf/target/vmlinux.h
  arch_flag="-D__TARGET_ARCH_x86"
  if [ "$(uname -m)" = "aarch64" ] || [ "$(uname -m)" = "arm64" ]; then
    arch_flag="-D__TARGET_ARCH_arm64"
  fi
  clang -O2 -g -target bpf "${arch_flag}" -I crates/shade-ebpf/target \
    -c crates/shade-ebpf/src/shade_ebpf.c -o crates/shade-ebpf/target/shade_ebpf.o
fi
if [ -d ui ] && command -v npm >/dev/null 2>&1; then
  (cd ui && npm install --no-audit --no-fund && npm run build)
fi
cargo build --workspace --release

echo "[install] Installing binaries and compact .json.gz Two-Head Fusion models to ${SHADE_DIR}..."
install -d -m 0755 /usr/local/bin "${SHADE_DIR}/models" /var/lib/shade /etc/shade
install -m 0755 target/release/shade-agent /usr/local/bin/shade-agent
install -m 0755 target/release/shade-sinkhole /usr/local/bin/shade-sinkhole
install -m 0755 target/release/shade-controller /usr/local/bin/shade-controller
install -m 0755 target/release/shade-ctl /usr/local/bin/shade-ctl
cp -f models/*.json models/*.json.gz "${SHADE_DIR}/models/" 2>/dev/null || true

# Auto-generate strong Bearer tokens for Operator API & Worker Ingest (mode 0600, never logged)
SHADE_API_KEY="${SHADE_API_KEY:-$(openssl rand -hex 24)}"
SHADE_INGEST_KEY="${SHADE_INGEST_KEY:-$(openssl rand -hex 24)}"

umask 077
cat > /etc/shade/shade.env <<EOF
VIRTAX_API=${VIRTAX_API}
VIRTAX_API_KEY=${VIRTAX_API_KEY}
SHADE_LISTEN=${SHADE_LISTEN}
SHADE_POLICY=${SHADE_POLICY}
SHADE_API_KEY=${SHADE_API_KEY}
SHADE_INGEST_KEY=${SHADE_INGEST_KEY}
SHADE_CONTROLLER_URL=http://127.0.0.1:${SHADE_LISTEN##*:}
SHADE_SINKHOLE_IP=${SHADE_SINKHOLE_IP}
SHADE_SINKHOLE_BIND=${SHADE_SINKHOLE_IP}
SHADE_SINKHOLE_CIDR=${SHADE_SINKHOLE_IP}/32
SHADE_MODELS_DIR=${SHADE_DIR}/models
SHADE_DB=/var/lib/shade/shade.db
EOF
chmod 0600 /etc/shade/shade.env
umask 022

echo "[install] Installing systemd units..."
install -m 0644 deploy/systemd/shade-controller.service /etc/systemd/system/shade-controller.service
install -m 0644 deploy/systemd/shade-sinkhole.service /etc/systemd/system/shade-sinkhole.service
install -m 0644 deploy/systemd/shade-agent.service /etc/systemd/system/shade-agent.service

systemctl daemon-reload
systemctl enable --now shade-controller.service shade-sinkhole.service shade-agent.service

echo "[install] Installed successfully! Bearer tokens written to /etc/shade/shade.env (0600)."
echo "  systemctl status shade-controller shade-sinkhole shade-agent"
echo "  sudo bash -c 'source /etc/shade/shade.env && shade-ctl --url \$SHADE_CONTROLLER_URL verify'"

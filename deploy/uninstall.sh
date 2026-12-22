#!/usr/bin/env bash
set -euo pipefail

# deploy/uninstall.sh — Cleanly remove shade systemd services, binaries, models, and veth pair

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

PURGE_DATA=0
if [ "${1:-}" = "--purge" ]; then
  PURGE_DATA=1
fi

echo "[uninstall] Stopping and disabling shade systemd services..."
systemctl disable --now shade-agent.service shade-sinkhole.service shade-controller.service 2>/dev/null || true

rm -f /etc/systemd/system/shade-agent.service \
      /etc/systemd/system/shade-sinkhole.service \
      /etc/systemd/system/shade-controller.service
systemctl daemon-reload

echo "[uninstall] Removing installed binaries, models, and /etc/shade..."
rm -f /usr/local/bin/shade-agent \
      /usr/local/bin/shade-sinkhole \
      /usr/local/bin/shade-controller \
      /usr/local/bin/shade-ctl
rm -rf /opt/shade /etc/shade /sys/fs/bpf/shade

if ip link show shade-sk0 >/dev/null 2>&1; then
  ip link del shade-sk0 2>/dev/null || true
fi

if [ "$PURGE_DATA" -eq 1 ]; then
  echo "[uninstall] Purging /var/lib/shade SQLite state (--purge)..."
  rm -rf /var/lib/shade
else
  echo "[uninstall] Preserved /var/lib/shade (pass --purge to remove SQLite state)."
fi

echo "[uninstall] Complete."

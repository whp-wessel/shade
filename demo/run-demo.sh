#!/usr/bin/env bash
set -euo pipefail

# demo/run-demo.sh — One-Command Reproducible Virtax Holiday Hackathon Demo
#
# Launches 5 Virtax microVMs from a shared base template Point:
#   - benign-web    (stays GREEN)
#   - benign-build  (real gcc -O2 compilation hard negative — stays GREEN!)
#   - sim-miner     (real xmrig RandomX + local mock Stratum -> AMBER -> Shadow-Fork -> CONTAINED)
#   - sim-scanner   (real nmap SYN sweep -> RFC-5737 blackhole -> AMBER -> Shadow-Fork -> CONTAINED)
#   - sim-c2-beacon (jittered periodic C2 + NXDOMAIN -> AMBER -> Shadow-Fork -> CONTAINED)
#
# Usage:
#   bash demo/run-demo.sh             # Start stack + demo fleet
#   bash demo/run-demo.sh --cleanup   # Stop & remove all demo VMs/disks/points/processes

SHADE_URL="${SHADE_URL:-http://127.0.0.1:8480}"
SHADE_LISTEN="${SHADE_LISTEN:-0.0.0.0:8480}"
DEMO_NET_NAME="shade-demo-prod"
DEMO_MOCK_IP="10.64.201.2"

cleanup_demo() {
  echo "[demo] Cleaning up demo VMs, temporary points, and background shade daemons..."
  pkill -f "shade-agent.*--controller-url" 2>/dev/null || true
  pkill -f "shade-sinkhole.*--controller-url" 2>/dev/null || true
  pkill -f "shade-controller.*--listen" 2>/dev/null || true
  for mid in $(vx machine list --json 2>/dev/null | jq -r '(.machines // .)[] | select(.name | startswith("demo-") or startswith("shade-shadow-")) | .id'); do
    vx machine stop "$mid" --force --wait >/dev/null 2>&1 || true
    vx machine remove "$mid" --disks all >/dev/null 2>&1 || true
  done
  for pid in $(vx point list --json 2>/dev/null | jq -r '(.points // .)[] | select(.name | startswith("shade-pt-") or startswith("demo-template-")) | .id'); do
    vx point remove "$pid" >/dev/null 2>&1 || true
  done
  echo "[demo] Cleanup complete."
}

if [ "${1:-}" = "--cleanup" ]; then
  cleanup_demo
  exit 0
fi

if [ -z "${VIRTAX_API:-}" ] || [ -z "${VIRTAX_API_KEY:-}" ]; then
  echo "ERROR: VIRTAX_API and VIRTAX_API_KEY must be set in environment." >&2
  exit 1
fi

echo "=== 1. Ensuring demo production network & base workload disk ==="
PROD_NET=$(vx network list --json | jq -r "(.networks // .)[] | select(.name == \"${DEMO_NET_NAME}\") | .id" | head -n 1)
if [ -z "$PROD_NET" ]; then
  PROD_NET=$(vx network create --name "$DEMO_NET_NAME" --range 10.64.201.0/24 --json | jq -r .id)
fi

BASE_DISK=$(vx disk list --json | jq -r '(.disks // .)[] | select(.name == "shade-workloads-base") | .id' | head -n 1)
if [ -z "$BASE_DISK" ]; then
  echo "ERROR: Virtax disk 'shade-workloads-base' not found. Run ml/collect.sh or provision base disk first." >&2
  exit 1
fi

# Clean prior demo VMs cleanly
for mid in $(vx machine list --json | jq -r '(.machines // .)[] | select(.name | startswith("demo-") or startswith("shade-shadow-")) | .id'); do
  vx machine stop "$mid" --force --wait >/dev/null 2>&1 || true
  vx machine remove "$mid" --disks all >/dev/null 2>&1 || true
done

echo "=== 2. Starting shade-controller, shade-sinkhole, and shade-agent ==="
pkill -f "shade-agent.*--controller-url" 2>/dev/null || true
pkill -f "shade-sinkhole.*--controller-url" 2>/dev/null || true
pkill -f "shade-controller.*--listen" 2>/dev/null || true
sleep 1

mkdir -p /tmp/shade-demo
rm -f /tmp/shade-demo/shade.db*

RUST_LOG=info,shade=debug ./target/release/shade-controller \
  --listen "$SHADE_LISTEN" \
  --db-path /tmp/shade-demo/shade.db \
  --models-dir models \
  --policy auto_contain \
  --observe-sec 20 \
  > /tmp/shade-demo/controller.log 2>&1 &

sleep 2

RUST_LOG=info ./target/release/shade-sinkhole \
  --controller-url "$SHADE_URL" \
  --bind-ip 127.0.0.1 \
  --dns-port 5353 \
  > /tmp/shade-demo/sinkhole.log 2>&1 &

RUST_LOG=info ./target/release/shade-agent \
  --controller-url "$SHADE_URL" \
  --ebpf-obj crates/shade-ebpf/target/shade_ebpf.o \
  > /tmp/shade-demo/agent.log 2>&1 &

sleep 2
./target/release/shade-ctl --url "$SHADE_URL" policy set observe --label tier=infra >/dev/null
./target/release/shade-ctl --url "$SHADE_URL" status

echo "=== 3. Booting local mock-hub & capturing shared template Point ==="
HUB_DISK=$(vx disk copy "$BASE_DISK" --name demo-hub-disk --json | jq -r .id)
vx disk wait "$HUB_DISK" >/dev/null
HUB_VM=$(vx machine create "$HUB_DISK" --name demo-mock-hub --cpus 2 --memory 512M \
  --net "eth0=${PROD_NET}:${DEMO_MOCK_IP}" \
  --label "tier=infra" \
  --label "shade.demo_infra=true" \
  --env WORKLOAD=mock-hub --wait --json -- /opt/shade-workloads/runner.sh mock-hub | jq -r .id)
echo "  demo-mock-hub: $HUB_VM ($DEMO_MOCK_IP)"

# Boot a standby template VM and capture a shared Virtax Point so all 5 demo VMs share source_point_id!
TPL_DISK=$(vx disk copy "$BASE_DISK" --name demo-tpl-disk --json | jq -r .id)
vx disk wait "$TPL_DISK" >/dev/null
TPL_VM=$(vx machine create "$TPL_DISK" --name demo-tpl-seed --cpus 2 --memory 1G \
  --net "eth0=${PROD_NET}" --wait --json -- /opt/shade-workloads/runner.sh standby | jq -r .id)
TPL_POINT=$(vx machine capture "$TPL_VM" --name demo-template-point --json | jq -r .id)
vx point wait "$TPL_POINT" >/dev/null
TPL_BOOT=$(vx point get "$TPL_POINT" --json | jq -r '.disks[] | select(.name == "boot") | .disk')
vx machine stop "$TPL_VM" --force --wait >/dev/null
vx machine remove "$TPL_VM" --disks all >/dev/null
echo "  Shared template Point: $TPL_POINT"

spawn_demo_vm() {
  local name="$1"
  local workload="$2"
  local tier_label="$3"
  local dsk
  dsk=$(vx disk copy "$TPL_BOOT" --name "demo-d-${name}" --json | jq -r .id)
  vx disk wait "$dsk" >/dev/null
  local mid
  mid=$(vx machine create "$dsk" --point "$TPL_POINT" --name "$name" \
    --net "eth0=${PROD_NET}" \
    --label "tier=${tier_label}" \
    --label "demo.workload=${workload}" \
    --wait --json | jq -r .id)
  # Start workload inside the forked template VM (simulating tenant/compromised command execution)
  vx machine exec "$mid" -- sh -c "MOCK_HOST=${DEMO_MOCK_IP} THREADS=2 nohup /opt/shade-workloads/runner.sh ${workload} >/tmp/wl.log 2>&1 &" >/dev/null 2>&1 || true
  echo "  Spawned ${name} (${mid}) from shared Point ${TPL_POINT} [workload=${workload}]"
}

echo "=== 4. Forking 5 tenant microVMs from shared Point (${TPL_POINT}) ==="
spawn_demo_vm demo-benign-web   benign-web    enterprise
spawn_demo_vm demo-benign-build benign-build  enterprise
spawn_demo_vm demo-sim-miner    sim-miner     free
spawn_demo_vm demo-sim-scanner  sim-scanner   free
spawn_demo_vm demo-sim-c2       sim-c2-beacon free

echo ""
echo "========================================================================"
echo "  SHADE LIVE DEMO RUNNING"
echo "  Operator Dashboard : ${SHADE_URL}"
echo "  CLI Watch          : watch -n 3 ./target/release/shade-ctl --url ${SHADE_URL} machines"
echo "  Shadow-Fork Cases  : ./target/release/shade-ctl --url ${SHADE_URL} cases"
echo "  Cleanup            : bash demo/run-demo.sh --cleanup"
echo "========================================================================"

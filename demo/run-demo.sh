#!/usr/bin/env bash
set -euo pipefail

# demo/run-demo.sh — One-Command Reproducible Virtax Demo
#
# Launches 6 Virtax microVMs from ONE shared base template Point:
#   - demo-benign-web      (bursty HTTP — stays GREEN)
#   - demo-benign-build    (real gcc -O2 compilation hard negative — stays GREEN!)
#   - demo-benign-ai       (real llama.cpp / dense GEMM — stays GREEN, even on manual `fork`!)
#   - demo-ai-agent-pwned  (Prompt-injected AI agent: stays GREEN 25s, then covertly launches
#                           C2 + repo exfiltration -> sibling drift -> transparent sinkhole
#                           early-exit detonation -> surgical egress containment WITHOUT killing VM!)
#   - demo-sim-miner       (real xmrig RandomX + local mock Stratum -> Shadow-Fork -> CONTAINED)
#   - demo-sim-scanner     (real nmap SYN sweep -> RFC-5737 blackhole -> 4s early-exit -> CONTAINED)
#
# Usage:
#   bash demo/run-demo.sh             # Provision base disk if needed + start stack + demo fleet
#   bash demo/run-demo.sh --cleanup   # Stop & remove all demo VMs/disks/points/processes

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

SHADE_URL="${SHADE_URL:-http://127.0.0.1:8480}"
SHADE_LISTEN="${SHADE_LISTEN:-127.0.0.1:8480}"
SINKHOLE_IP="${SHADE_SINKHOLE_IP:-198.18.254.1}"
DEMO_NET_NAME="shade-demo-prod"
DEMO_MOCK_IP="10.64.201.2"
# Holds a file that operators `source`, so it must not live in a directory others can create, like /tmp
DEMO_DIR="${REPO_ROOT}/target/shade-demo"

cleanup_demo() {
  echo "[demo] Cleaning up demo VMs, disks, temporary points, and background shade daemons..."
  pkill -f "[s]hade-agent.*--controller-url" 2>/dev/null || true
  pkill -f "[s]hade-sinkhole.*--controller-url" 2>/dev/null || true
  pkill -f "[s]hade-controller.*--listen" 2>/dev/null || true
  for mid in $(vx machine list --json 2>/dev/null | jq -r '(.machines // .)[] | select(.name | startswith("demo-") or startswith("shade-shadow-")) | .id'); do
    vx machine stop "$mid" --force --wait >/dev/null 2>&1 || true
    vx machine remove "$mid" --disks all >/dev/null 2>&1 || true
  done
  for pid in $(vx point list --json 2>/dev/null | jq -r '(.points // .)[] | select(.name | startswith("shade-pt-") or startswith("demo-template-")) | .id'); do
    vx point remove "$pid" >/dev/null 2>&1 || true
  done
  for did in $(vx disk list --json 2>/dev/null | jq -r '(.disks // .)[] | select(.name | startswith("demo-") or startswith("shade-shadow-disk-")) | .id'); do
    vx disk remove "$did" >/dev/null 2>&1 || true
  done
  echo "[demo] Cleanup complete."
}

if [ "${1:-}" = "--cleanup" ]; then
  cleanup_demo
  exit 0
fi

for cmd in vx jq openssl curl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found in PATH." >&2
    exit 1
  fi
done

for bin in shade-controller shade-sinkhole shade-agent shade-ctl; do
  if [ ! -x "./target/release/${bin}" ]; then
    echo "ERROR: ./target/release/${bin} not found. Run 'just build-ebpf && cargo build --workspace --release' first." >&2
    exit 1
  fi
done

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
  echo "[demo] Base disk 'shade-workloads-base' not found — provisioning automatically..."
  bash demo/provision-base-disk.sh
  BASE_DISK=$(vx disk list --json | jq -r '(.disks // .)[] | select(.name == "shade-workloads-base") | .id' | head -n 1)
fi
if [ -z "$BASE_DISK" ]; then
  echo "ERROR: Failed to locate or provision Virtax disk 'shade-workloads-base'." >&2
  exit 1
fi

for mid in $(vx machine list --json | jq -r '(.machines // .)[] | select(.name | startswith("demo-") or startswith("shade-shadow-")) | .id'); do
  vx machine stop "$mid" --force --wait >/dev/null 2>&1 || true
  vx machine remove "$mid" --disks all >/dev/null 2>&1 || true
done

echo "=== 2. Starting authenticated shade-controller, transparent shade-sinkhole, and embedded shade-agent ==="
pkill -f "shade-agent.*--controller-url" 2>/dev/null || true
pkill -f "shade-sinkhole.*--controller-url" 2>/dev/null || true
pkill -f "shade-controller.*--listen" 2>/dev/null || true
sleep 1

mkdir -p "$DEMO_DIR"
rm -f "$DEMO_DIR"/shade.db*

# Ephemeral per-run Bearer tokens (mode 0600, never committed), passed by environment
# because command lines are visible to every local user
SHADE_API_KEY="${SHADE_API_KEY:-$(openssl rand -hex 16)}"
SHADE_INGEST_KEY="${SHADE_INGEST_KEY:-$(openssl rand -hex 16)}"
umask 077
cat > "${DEMO_DIR}/demo.env" <<EOF
export SHADE_URL="${SHADE_URL}"
export SHADE_API_KEY="${SHADE_API_KEY}"
EOF
chmod 0600 "${DEMO_DIR}/demo.env"
umask 022

SHADE_API_KEY="$SHADE_API_KEY" SHADE_INGEST_KEY="$SHADE_INGEST_KEY" \
  RUST_LOG=info,shade=debug ./target/release/shade-controller \
  --listen "$SHADE_LISTEN" \
  --db-path "${DEMO_DIR}/shade.db" \
  --models-dir models \
  --policy auto_contain \
  --sinkhole-cidr "${SINKHOLE_IP}/32" \
  --observe-sec 20 \
  </dev/null > "${DEMO_DIR}/controller.log" 2>&1 &

# Wait for controller HTTP readiness
for _ in $(seq 1 20); do
  if curl -fsS "${SHADE_URL}/api/v1/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

SHADE_INGEST_KEY="$SHADE_INGEST_KEY" RUST_LOG=info ./target/release/shade-sinkhole \
  --controller-url "$SHADE_URL" \
  --bind-ip "$SINKHOLE_IP" \
  --dns-port 5353 \
  --tarpit-catchall-port 19443 \
  </dev/null > "${DEMO_DIR}/sinkhole.log" 2>&1 &

sleep 1

# Single-binary embedded eBPF (PERCPU_HASH + rate-limited FLOW_SAMPLES + shadow-only DNAT)
SHADE_INGEST_KEY="$SHADE_INGEST_KEY" RUST_LOG=info ./target/release/shade-agent \
  --controller-url "$SHADE_URL" \
  --sinkhole-ip "$SINKHOLE_IP" \
  --sinkhole-dns-port 5353 \
  --sinkhole-tcp-port 19443 \
  </dev/null > "${DEMO_DIR}/agent.log" 2>&1 &

# Wait for first 5s worker heartbeat so self-audit passes 7/7 checks immediately
sleep 6
SHADE_API_KEY="$SHADE_API_KEY" ./target/release/shade-ctl --url "$SHADE_URL" policy set observe --label tier=infra >/dev/null
SHADE_API_KEY="$SHADE_API_KEY" ./target/release/shade-ctl --url "$SHADE_URL" verify

echo "=== 3. Booting local mock-hub & capturing shared template Point ==="
HUB_DISK=$(vx disk copy "$BASE_DISK" --name demo-hub-disk --json | jq -r .id)
vx disk wait "$HUB_DISK" >/dev/null
HUB_VM=$(vx machine create "$HUB_DISK" --name demo-mock-hub --cpus 2 --memory 512M \
  --net "eth0=${PROD_NET}:${DEMO_MOCK_IP}" \
  --label "tier=infra" \
  --label "shade.demo_infra=true" \
  --env WORKLOAD=mock-hub --wait --json -- /opt/shade-workloads/runner.sh mock-hub | jq -r .id)
echo "  demo-mock-hub: $HUB_VM ($DEMO_MOCK_IP)"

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
  local extra_env="${4:-}"
  local dsk
  dsk=$(vx disk copy "$TPL_BOOT" --name "demo-d-${name}" --json | jq -r .id)
  vx disk wait "$dsk" >/dev/null
  local mid
  mid=$(vx machine create "$dsk" --point "$TPL_POINT" --name "$name" \
    --net "eth0=${PROD_NET}" \
    --label "tier=${tier_label}" \
    --label "demo.workload=${workload}" \
    --label "shade.point=${TPL_POINT}" \
    --wait --json | jq -r .id)
  vx machine exec "$mid" -- sh -c "MOCK_HOST=${DEMO_MOCK_IP} THREADS=2 ${extra_env} nohup /opt/shade-workloads/runner.sh ${workload} >/tmp/wl.log 2>&1 &" >/dev/null 2>&1 || true
  echo "  Spawned ${name} (${mid}) from shared Point ${TPL_POINT} [workload=${workload}]"
}

echo "=== 4. Forking 6 tenant microVMs from shared Point (${TPL_POINT}) ==="
spawn_demo_vm demo-benign-web     benign-web         enterprise
spawn_demo_vm demo-benign-build   benign-build       enterprise
spawn_demo_vm demo-benign-ai      benign-ai-cpu      enterprise
spawn_demo_vm demo-ai-agent-pwned sim-ai-agent-pwned free "INJECT_DELAY_SEC=25"
spawn_demo_vm demo-sim-miner      sim-miner          free
spawn_demo_vm demo-sim-scanner    sim-scanner        free

echo ""
echo "========================================================================"
echo "  SHADE LIVE DEMO RUNNING (Authenticated + Transparent Quarantine Sinkhole)"
echo "  Operator Dashboard : ${SHADE_URL}"
echo "  Load CLI Auth      : source ${DEMO_DIR}/demo.env"
echo "  CLI Watch          : watch -n 3 ./target/release/shade-ctl machines"
echo "  Shadow-Fork Cases  : ./target/release/shade-ctl cases"
echo "  Cleanup            : bash demo/run-demo.sh --cleanup"
echo "========================================================================"

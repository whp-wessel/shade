#!/usr/bin/env bash
set -euo pipefail

# ml/collect.sh — Parallel Wave Self-Harvesting of Real-Binary Workloads on Live Virtax
#
# Uses per-VM Virtax labels (`shade.record_label`, `shade.record_workload`, `shade.record_run_id`)
# so a single `shade-agent` harvests 5-6 real-binary Virtax VMs concurrently per wave.
# Produces >= 150 windows/class across 30+ independent VM runs (~4 minutes total).
# All abuse workloads point STRICTLY at `shade-mock-hub` (10.64.200.2) or RFC-5737 `198.51.100.0/24`.

OUT_CSV="${1:-ml/data/virtax_live.csv}"
IMAGE_REF="${SHADE_WORKLOAD_IMAGE:-localhost:5050/shade-workloads:latest}"
AGENT_BIN="${SHADE_AGENT_BIN:-./target/release/shade-agent}"
EBPF_OBJ="${SHADE_EBPF_OBJ:-crates/shade-ebpf/target/shade_ebpf.o}"
WAVE_SECS="${SHADE_WAVE_SECS:-65}"
MOCK_IP="10.64.200.2"

mkdir -p "$(dirname "$OUT_CSV")"
rm -f "$OUT_CSV"

LAB_NET=$(vx network list --json | jq -r '(.networks // .)[] | select(.name == "shade-lab") | .id' | head -n 1)
if [ -z "$LAB_NET" ]; then
  LAB_NET=$(vx network create --name shade-lab --range 10.64.200.0/24 --json | jq -r .id)
fi

cleanup_col() {
  for mid in $(vx machine list --json | jq -r '(.machines // .)[] | select(.name | startswith("shade-col-")) | .id'); do
    vx machine stop "$mid" --force --wait >/dev/null 2>&1 || true
    vx machine remove "$mid" --disks all >/dev/null 2>&1 || true
  done
}
cleanup_col
trap cleanup_col EXIT

BASE_DISK=$(vx disk list --json | jq -r '(.disks // .)[] | select(.name == "shade-workloads-base") | .id' | head -n 1)
if [ -z "$BASE_DISK" ]; then
  echo "[collect] Importing $IMAGE_REF into Virtax..."
  CRED_ARGS=()
  CRED_ID=$(vx registry list --json 2>/dev/null | jq -r '(.credentials // .)[] | select(.registry == "localhost:5050") | .id' | head -n 1 || true)
  if [ -n "$CRED_ID" ]; then
    CRED_ARGS=(--credential "$CRED_ID")
  fi
  BASE_DISK=$(vx disk from-image "$IMAGE_REF" "${CRED_ARGS[@]}" --name shade-workloads-base --json | jq -r .id)
  vx disk wait "$BASE_DISK"
fi

# Boot shade-mock-hub at 10.64.200.2 (excluded from CSV by --record-target shade-col-w)
HUB_DISK=$(vx disk copy "$BASE_DISK" --name shade-col-hub-disk --json | jq -r .id)
vx disk wait "$HUB_DISK" >/dev/null
HUB_VM=$(vx machine create "$HUB_DISK" --name shade-col-mock-hub --cpus 2 --memory 512M \
  --net "eth0=${LAB_NET}:${MOCK_IP}" \
  --env WORKLOAD=mock-hub --wait --json -- /opt/shade-workloads/runner.sh mock-hub | jq -r .id)
echo "[collect] shade-mock-hub running: $HUB_VM at $MOCK_IP"

spawn_vm() {
  local label="$1"
  local workload="$2"
  local run_id="$3"
  local cpus="$4"
  local mem="$5"
  local wl_cmd="$6"
  shift 6

  local dsk
  dsk=$(vx disk copy "$BASE_DISK" --name "shade-col-d-${run_id}" --json | jq -r .id)
  vx disk wait "$dsk" >/dev/null

  vx machine create "$dsk" \
    --name "shade-col-w-${run_id}" \
    --cpus "$cpus" --memory "$mem" \
    --net "eth0=${LAB_NET}" \
    --label "shade.record_label=${label}" \
    --label "shade.record_workload=${workload}" \
    --label "shade.record_run_id=${run_id}" \
    --env "WORKLOAD=${wl_cmd}" \
    --env "MOCK_HOST=${MOCK_IP}" \
    --env "THREADS=${cpus}" \
    "$@" \
    --wait --json -- /opt/shade-workloads/runner.sh "$wl_cmd" >/dev/null
}

destroy_wave() {
  for mid in $(vx machine list --json | jq -r '(.machines // .)[] | select(.name | startswith("shade-col-w-")) | .id'); do
    vx machine stop "$mid" --force --wait >/dev/null 2>&1 || true
    vx machine remove "$mid" --disks all >/dev/null 2>&1 || true
  done
}

record_wave() {
  local wave_name="$1"
  echo "[collect] Recording ${wave_name} for ${WAVE_SECS}s (after 10s warmup)..."
  sleep 10
  "$AGENT_BIN" \
    --ebpf-obj "$EBPF_OBJ" \
    --record-csv "$OUT_CSV" \
    --record-target "shade-col-w-" \
    --no-post \
    --duration-sec "$WAVE_SECS" 2>&1 | grep -E "reconciled|duration|WARN|ERROR" || true
  destroy_wave
}

# --- WAVE 1: Benign & Hard Negatives Run 1 ---
spawn_vm benign benign-idle       "idle-r1"     1 256M benign-idle &
spawn_vm benign benign-web        "web-r1"      1 512M benign-web &
spawn_vm benign benign-build      "build-r1"    2 1G   benign-build &
spawn_vm benign benign-ai-cpu     "aicpu-r1"    2 1G   benign-ai-cpu &
spawn_vm benign benign-compress   "compress-r1" 2 1G   benign-compress &
spawn_vm benign benign-dev-poller "poller-r1"   1 512M benign-dev-poller &
wait
record_wave "wave1-benign-r1"

# --- WAVE 2: Benign & Hard Negatives Run 2 ---
spawn_vm benign benign-idle       "idle-r2"     1 256M benign-idle &
spawn_vm benign benign-web        "web-r2"      2 512M benign-web &
spawn_vm benign benign-build      "build-r2"    1 1G   benign-build &
spawn_vm benign benign-ai-cpu     "aicpu-r2"    1 1G   benign-ai-cpu &
spawn_vm benign benign-compress   "compress-r2" 1 1G   benign-compress &
spawn_vm benign benign-dev-poller "poller-r2"   1 512M benign-dev-poller &
wait
record_wave "wave2-benign-r2"

# --- WAVE 3: Benign & Hard Negatives Run 3 ---
spawn_vm benign benign-web        "web-r3"      1 512M benign-web &
spawn_vm benign benign-build      "build-r3"    2 1G   benign-build &
spawn_vm benign benign-ai-cpu     "aicpu-r3"    2 1G   benign-ai-cpu &
spawn_vm benign benign-compress   "compress-r3" 2 1G   benign-compress &
spawn_vm benign benign-dev-poller "poller-r3"   1 512M benign-dev-poller &
wait
record_wave "wave3-benign-r3"

# --- WAVE 4: Real Cryptominer (xmrig RandomX 100%/75%/50% + fallback scratchpad) ---
spawn_vm cryptominer sim-miner-xmrig-100 "miner-r1" 2 1G sim-miner --env MINER_CPU_PCT=100 &
spawn_vm cryptominer sim-miner-xmrig-75  "miner-r2" 2 1G sim-miner --env MINER_CPU_PCT=75 &
spawn_vm cryptominer sim-miner-xmrig-1c  "miner-r3" 1 1G sim-miner --env MINER_CPU_PCT=100 &
spawn_vm cryptominer sim-miner-50pct     "miner-r4" 2 1G sim-miner --env MINER_CPU_PCT=50 --env USE_FALLBACK_MINER=1 &
spawn_vm cryptominer sim-miner-100pct    "miner-r5" 2 1G sim-miner --env MINER_CPU_PCT=100 --env USE_FALLBACK_MINER=1 &
wait
record_wave "wave4-cryptominer"

# --- WAVE 5: Real Port Scanners (nmap fast & stealth) + Real Data Exfil ---
spawn_vm net_scanner sim-scanner-fast    "scan-r1"  1 512M sim-scanner --env SCAN_MODE=fast &
spawn_vm net_scanner sim-scanner-fast    "scan-r2"  2 512M sim-scanner --env SCAN_MODE=fast &
spawn_vm net_scanner sim-scanner-stealth "scan-r3"  1 512M sim-scanner --env SCAN_MODE=stealth &
spawn_vm net_scanner sim-scanner-fast    "scan-r4"  1 512M sim-scanner --env SCAN_MODE=fast &
spawn_vm data_exfil  sim-exfil-8M        "exfil-r1" 1 512M sim-exfil   --env EXFIL_RATE=8M &
spawn_vm data_exfil  sim-exfil-4M        "exfil-r2" 2 512M sim-exfil   --env EXFIL_RATE=4M &
wait
record_wave "wave5-scanner-exfil"

# --- WAVE 6: Real Jittered C2 Beacons + More Exfil + More Scanner ---
spawn_vm c2_beacon  sim-c2-4s-0j   "c2-r1"    1 256M sim-c2-beacon --env C2_INTERVAL=4 --env C2_JITTER=0 &
spawn_vm c2_beacon  sim-c2-5s-10j  "c2-r2"    1 256M sim-c2-beacon --env C2_INTERVAL=5 --env C2_JITTER=10 &
spawn_vm c2_beacon  sim-c2-6s-20j  "c2-r3"    1 256M sim-c2-beacon --env C2_INTERVAL=6 --env C2_JITTER=20 &
spawn_vm c2_beacon  sim-c2-5s-5j   "c2-r4"    1 256M sim-c2-beacon --env C2_INTERVAL=5 --env C2_JITTER=5 &
spawn_vm data_exfil sim-exfil-12M  "exfil-r3" 1 512M sim-exfil     --env EXFIL_RATE=12M &
spawn_vm data_exfil sim-exfil-2M   "exfil-r4" 1 512M sim-exfil     --env EXFIL_RATE=2M &
wait
record_wave "wave6-c2-exfil"

echo "[collect] Harvest complete! Row counts by (label, workload):"
wc -l "$OUT_CSV"
tail -n +2 "$OUT_CSV" | cut -d, -f1,2 | sort | uniq -c

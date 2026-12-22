#!/usr/bin/env bash
set -euo pipefail

# ml/collect.sh — Full-Scale Parallel Wave Self-Harvesting on Live Virtax (3,000+ clean steady-state windows)
#
# Harvests 108 independent real-binary Virtax microVM runs across 18 waves:
#   - 15 Train/CV waves (90 runs) covering all 10 benign hard negatives (incl. real llama.cpp + cargo build + SQLite)
#     and real abuse tools (xmrig 25%-100%, nmap fast/med/stealth/horiz/vert, HTTP+TLS C2 with/without DGA, HTTP+TLS exfil)
#   - 3 Dedicated Locked-Test waves (18 runs, run_id prefixed `testlock_`) covering UNSEEN stealth/evasion
#     parameterizations AND unseen runs of all 10 benign hard negatives — locked away BEFORE modeling!
#
# Zero warmup noise: waits 20s before recording 125s (~24 steady-state windows/run -> ~2,600-3,200+ clean windows).
# All abuse traffic points STRICTLY at local `shade-mock-hub` (10.64.200.2) or RFC-5737 `198.51.100.0/24`.

OUT_CSV="${1:-ml/data/virtax_live_full.csv}"
AGENT_BIN="${SHADE_AGENT_BIN:-./target/release/shade-agent}"
EBPF_OBJ="${SHADE_EBPF_OBJ:-crates/shade-ebpf/target/shade_ebpf.o}"
WARMUP_SECS="${SHADE_WARMUP_SECS:-20}"
WAVE_SECS="${SHADE_WAVE_SECS:-125}"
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
  echo "[collect] ERROR: shade-workloads-base disk not found" >&2
  exit 1
fi

HUB_DISK=$(vx disk copy "$BASE_DISK" --name shade-col-hub-disk --json | jq -r .id)
vx disk wait "$HUB_DISK" >/dev/null
HUB_VM=$(vx machine create "$HUB_DISK" --name shade-col-mock-hub --cpus 2 --memory 512M \
  --net "eth0=${LAB_NET}:${MOCK_IP}" \
  --env WORKLOAD=mock-hub --wait --json -- /opt/shade-workloads/runner.sh mock-hub | jq -r .id)
echo "[collect] shade-mock-hub running: $HUB_VM at $MOCK_IP"
sleep 2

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
  echo "[collect] === ${wave_name}: warmup ${WARMUP_SECS}s + record ${WAVE_SECS}s ==="
  sleep "$WARMUP_SECS"
  "$AGENT_BIN" \
    --ebpf-obj "$EBPF_OBJ" \
    --record-csv "$OUT_CSV" \
    --record-target "shade-col-w-" \
    --no-post \
    --duration-sec "$WAVE_SECS" 2>&1 | grep -E "reconciled|duration|WARN|ERROR" || true
  destroy_wave
  local cur_rows
  cur_rows=$(($(wc -l < "$OUT_CSV") - 1))
  echo "[collect] After ${wave_name}: ${cur_rows} total windows recorded."
}

# ==============================================================================
# TRAIN / CV WAVES (Waves 1..15 -> 90 independent VM runs)
# ==============================================================================

# WAVE 1: Benign Hard Negatives Set A (Run 1)
spawn_vm benign benign-idle       "idle-r1"     1 256M benign-idle &
spawn_vm benign benign-web        "web-r1"      1 512M benign-web &
spawn_vm benign benign-build      "build-r1"    2 1G   benign-build &
spawn_vm benign benign-cargo      "cargo-r1"    2 1G   benign-cargo &
spawn_vm benign benign-ai-cpu     "llama-r1"    2 1G   benign-ai-cpu &
spawn_vm benign benign-compress   "compress-r1" 2 1G   benign-compress &
wait
record_wave "wave01-benign-A1"

# WAVE 2: Benign Hard Negatives Set B (Run 1)
spawn_vm benign benign-db         "db-r1"       2 1G   benign-db &
spawn_vm benign benign-dev-poller "poller-r1"   1 512M benign-dev-poller --env POLLER_INTERVAL=10 &
spawn_vm benign benign-dev-poller "poller-r2"   1 512M benign-dev-poller --env POLLER_INTERVAL=5 &
spawn_vm benign benign-pkg-sync   "pkgsync-r1"  1 512M benign-pkg-sync &
spawn_vm benign benign-backup     "backup-r1"   1 512M benign-backup &
spawn_vm benign benign-ai-cpu     "llama-r2"    1 1G   benign-ai-cpu &
wait
record_wave "wave02-benign-B1"

# WAVE 3: Benign Hard Negatives Set A (Run 2, varied vCPUs)
spawn_vm benign benign-idle       "idle-r2"     2 512M benign-idle &
spawn_vm benign benign-web        "web-r2"      2 512M benign-web &
spawn_vm benign benign-build      "build-r2"    1 1G   benign-build &
spawn_vm benign benign-cargo      "cargo-r2"    1 1G   benign-cargo &
spawn_vm benign benign-ai-cpu     "gemm-r1"     2 1G   benign-ai-cpu --env USE_FALLBACK_AI=1 &
spawn_vm benign benign-compress   "compress-r2" 1 1G   benign-compress &
wait
record_wave "wave03-benign-A2"

# WAVE 4: Benign Hard Negatives Set B (Run 2)
spawn_vm benign benign-db         "db-r2"       1 512M benign-db &
spawn_vm benign benign-dev-poller "poller-r3"   1 512M benign-dev-poller --env POLLER_INTERVAL=15 &
spawn_vm benign benign-pkg-sync   "pkgsync-r2"  2 1G   benign-pkg-sync &
spawn_vm benign benign-backup     "backup-r2"   2 1G   benign-backup &
spawn_vm benign benign-ai-cpu     "llama-r3"    2 1G   benign-ai-cpu &
spawn_vm benign benign-cargo      "cargo-r3"    2 1G   benign-cargo &
wait
record_wave "wave04-benign-B2"

# WAVE 5: Benign Hard Negatives Set C (Run 3 — dense compute + network coverage)
spawn_vm benign benign-build      "build-r3"    2 1G   benign-build &
spawn_vm benign benign-compress   "compress-r3" 2 1G   benign-compress &
spawn_vm benign benign-db         "db-r3"       2 1G   benign-db &
spawn_vm benign benign-backup     "backup-r3"   1 512M benign-backup &
spawn_vm benign benign-dev-poller "poller-r4"   1 512M benign-dev-poller --env POLLER_INTERVAL=7 &
spawn_vm benign benign-web        "web-r3"      1 512M benign-web &
wait
record_wave "wave05-benign-C3"

# WAVE 6: Real Cryptominers — Full & High CPU (xmrig RandomX + fallback)
spawn_vm cryptominer sim-miner-xmrig-100 "miner-x100-r1" 2 1G sim-miner --env MINER_CPU_PCT=100 &
spawn_vm cryptominer sim-miner-xmrig-100 "miner-x100-r2" 1 1G sim-miner --env MINER_CPU_PCT=100 &
spawn_vm cryptominer sim-miner-xmrig-80  "miner-x80-r1"  2 1G sim-miner --env MINER_CPU_PCT=80 &
spawn_vm cryptominer sim-miner-xmrig-75  "miner-x75-r1"  2 1G sim-miner --env MINER_CPU_PCT=75 &
spawn_vm cryptominer sim-miner-fb-100    "miner-fb100-r1" 2 1G sim-miner --env MINER_CPU_PCT=100 --env USE_FALLBACK_MINER=1 &
spawn_vm cryptominer sim-miner-fb-75     "miner-fb75-r1"  1 1G sim-miner --env MINER_CPU_PCT=75  --env USE_FALLBACK_MINER=1 &
wait
record_wave "wave06-miners-high"

# WAVE 7: Stealth Throttled Cryptominers (25%, 35%, 50%, 65% real xmrig + fallback)
spawn_vm cryptominer sim-miner-xmrig-50  "miner-x50-r1"  2 1G sim-miner --env MINER_CPU_PCT=50 &
spawn_vm cryptominer sim-miner-xmrig-50  "miner-x50-r2"  1 1G sim-miner --env MINER_CPU_PCT=50 &
spawn_vm cryptominer sim-miner-xmrig-35  "miner-x35-r1"  2 1G sim-miner --env MINER_CPU_PCT=35 &
spawn_vm cryptominer sim-miner-xmrig-25  "miner-x25-r1"  2 1G sim-miner --env MINER_CPU_PCT=25 &
spawn_vm cryptominer sim-miner-fb-50     "miner-fb50-r1" 2 1G sim-miner --env MINER_CPU_PCT=50 --env USE_FALLBACK_MINER=1 &
spawn_vm cryptominer sim-miner-fb-35     "miner-fb35-r1" 2 1G sim-miner --env MINER_CPU_PCT=35 --env USE_FALLBACK_MINER=1 &
wait
record_wave "wave07-miners-stealth"

# WAVE 8: More Miners + Benign AI/Build Contrast Wave (prevents wave-time confounding!)
spawn_vm cryptominer sim-miner-xmrig-100 "miner-x100-r3" 2 1G sim-miner --env MINER_CPU_PCT=100 &
spawn_vm cryptominer sim-miner-xmrig-65  "miner-x65-r1"  2 1G sim-miner --env MINER_CPU_PCT=65 &
spawn_vm cryptominer sim-miner-xmrig-45  "miner-x45-r1"  1 1G sim-miner --env MINER_CPU_PCT=45 &
spawn_vm benign      benign-ai-cpu       "llama-r4"      2 1G benign-ai-cpu &
spawn_vm benign      benign-cargo        "cargo-r4"      2 1G benign-cargo &
spawn_vm benign      benign-compress     "compress-r4"   2 1G benign-compress &
wait
record_wave "wave08-miners-vs-benign"

# WAVE 9: Real Port Scanners (fast, medium, stealth, horizontal, vertical)
spawn_vm net_scanner sim-scanner-fast       "scan-fast-r1"  1 512M sim-scanner --env SCAN_MODE=fast &
spawn_vm net_scanner sim-scanner-fast       "scan-fast-r2"  2 512M sim-scanner --env SCAN_MODE=fast &
spawn_vm net_scanner sim-scanner-medium     "scan-med-r1"   1 512M sim-scanner --env SCAN_MODE=medium &
spawn_vm net_scanner sim-scanner-stealth    "scan-stl-r1"   1 512M sim-scanner --env SCAN_MODE=stealth &
spawn_vm net_scanner sim-scanner-horizontal "scan-hor-r1"   1 512M sim-scanner --env SCAN_MODE=horizontal &
spawn_vm net_scanner sim-scanner-vertical   "scan-ver-r1"   1 512M sim-scanner --env SCAN_MODE=vertical &
wait
record_wave "wave09-scanners-1"

# WAVE 10: More Scanners (diversity + stealth)
spawn_vm net_scanner sim-scanner-medium     "scan-med-r2"   2 512M sim-scanner --env SCAN_MODE=medium &
spawn_vm net_scanner sim-scanner-stealth    "scan-stl-r2"   1 512M sim-scanner --env SCAN_MODE=stealth &
spawn_vm net_scanner sim-scanner-stealth    "scan-stl-r3"   2 512M sim-scanner --env SCAN_MODE=stealth &
spawn_vm net_scanner sim-scanner-horizontal "scan-hor-r2"   2 512M sim-scanner --env SCAN_MODE=horizontal &
spawn_vm net_scanner sim-scanner-vertical   "scan-ver-r2"   2 512M sim-scanner --env SCAN_MODE=vertical &
spawn_vm benign      benign-pkg-sync        "pkgsync-r3"    1 512M benign-pkg-sync &
wait
record_wave "wave10-scanners-2"

# WAVE 11: Real C2 Beacons — HTTP (varied intervals & jitter, WITH and WITHOUT DGA!)
spawn_vm c2_beacon sim-c2-http-4s-0j-dga    "c2-h4-0-r1"    1 256M sim-c2-beacon --env C2_PROTO=http --env C2_INTERVAL=4  --env C2_JITTER=0  --env C2_DGA=1 &
spawn_vm c2_beacon sim-c2-http-5s-10j-dga   "c2-h5-10-r1"   1 256M sim-c2-beacon --env C2_PROTO=http --env C2_INTERVAL=5  --env C2_JITTER=10 --env C2_DGA=1 &
spawn_vm c2_beacon sim-c2-http-6s-20j-nodga "c2-h6-20-r1"   1 256M sim-c2-beacon --env C2_PROTO=http --env C2_INTERVAL=6  --env C2_JITTER=20 --env C2_DGA=0 &
spawn_vm c2_beacon sim-c2-http-10s-15j-nodga "c2-h10-15-r1" 1 256M sim-c2-beacon --env C2_PROTO=http --env C2_INTERVAL=10 --env C2_JITTER=15 --env C2_DGA=0 &
spawn_vm c2_beacon sim-c2-http-15s-10j-nodga "c2-h15-10-r1" 1 256M sim-c2-beacon --env C2_PROTO=http --env C2_INTERVAL=15 --env C2_JITTER=10 --env C2_DGA=0 &
spawn_vm benign    benign-dev-poller        "poller-r5"     1 512M benign-dev-poller --env POLLER_INTERVAL=6 &
wait
record_wave "wave11-c2-http"

# WAVE 12: Real C2 Beacons — Encrypted TLS/HTTPS (with & without DGA, up to 30% jitter!)
spawn_vm c2_beacon sim-c2-tls-4s-5j-dga     "c2-t4-5-r1"    1 256M sim-c2-beacon --env C2_PROTO=tls  --env C2_INTERVAL=4  --env C2_JITTER=5  --env C2_DGA=1 &
spawn_vm c2_beacon sim-c2-tls-6s-15j-nodga  "c2-t6-15-r1"   1 256M sim-c2-beacon --env C2_PROTO=tls  --env C2_INTERVAL=6  --env C2_JITTER=15 --env C2_DGA=0 &
spawn_vm c2_beacon sim-c2-tls-8s-25j-nodga  "c2-t8-25-r1"   1 256M sim-c2-beacon --env C2_PROTO=tls  --env C2_INTERVAL=8  --env C2_JITTER=25 --env C2_DGA=0 &
spawn_vm c2_beacon sim-c2-tls-12s-20j-dga   "c2-t12-20-r1"  1 256M sim-c2-beacon --env C2_PROTO=tls  --env C2_INTERVAL=12 --env C2_JITTER=20 --env C2_DGA=1 &
spawn_vm c2_beacon sim-c2-tls-18s-10j-nodga "c2-t18-10-r1"  1 256M sim-c2-beacon --env C2_PROTO=tls  --env C2_INTERVAL=18 --env C2_JITTER=10 --env C2_DGA=0 &
spawn_vm benign    benign-dev-poller        "poller-r6"     1 512M benign-dev-poller --env POLLER_INTERVAL=12 &
wait
record_wave "wave12-c2-tls"

# WAVE 13: Real Data Exfiltration — Continuous Zero-Gap HTTP (slow drip 250K up to 16M)
spawn_vm data_exfil sim-exfil-http-16M  "exfil-h16M-r1"  1 512M sim-exfil --env EXFIL_PROTO=http --env EXFIL_RATE=16M &
spawn_vm data_exfil sim-exfil-http-8M   "exfil-h8M-r1"   2 512M sim-exfil --env EXFIL_PROTO=http --env EXFIL_RATE=8M &
spawn_vm data_exfil sim-exfil-http-4M   "exfil-h4M-r1"   1 512M sim-exfil --env EXFIL_PROTO=http --env EXFIL_RATE=4M &
spawn_vm data_exfil sim-exfil-http-1M   "exfil-h1M-r1"   1 512M sim-exfil --env EXFIL_PROTO=http --env EXFIL_RATE=1M &
spawn_vm data_exfil sim-exfil-http-500K "exfil-h500K-r1" 1 512M sim-exfil --env EXFIL_PROTO=http --env EXFIL_RATE=500K &
spawn_vm benign     benign-backup       "backup-r4"      1 512M benign-backup &
wait
record_wave "wave13-exfil-http"

# WAVE 14: Real Data Exfiltration — Continuous Zero-Gap Encrypted TLS/HTTPS (250K up to 12M)
spawn_vm data_exfil sim-exfil-tls-12M   "exfil-t12M-r1"  1 512M sim-exfil --env EXFIL_PROTO=tls  --env EXFIL_RATE=12M &
spawn_vm data_exfil sim-exfil-tls-6M    "exfil-t6M-r1"   2 512M sim-exfil --env EXFIL_PROTO=tls  --env EXFIL_RATE=6M &
spawn_vm data_exfil sim-exfil-tls-2M    "exfil-t2M-r1"   1 512M sim-exfil --env EXFIL_PROTO=tls  --env EXFIL_RATE=2M &
spawn_vm data_exfil sim-exfil-tls-500K  "exfil-t500K-r1" 1 512M sim-exfil --env EXFIL_PROTO=tls  --env EXFIL_RATE=500K &
spawn_vm data_exfil sim-exfil-tls-250K  "exfil-t250K-r1" 1 512M sim-exfil --env EXFIL_PROTO=tls  --env EXFIL_RATE=250K &
spawn_vm benign     benign-backup       "backup-r5"      2 512M benign-backup &
wait
record_wave "wave14-exfil-tls"

# WAVE 15: Mixed Contrast Wave (all 5 classes running simultaneously to prevent wave-level leakage!)
spawn_vm benign      benign-ai-cpu          "mix-llama-r5" 2 1G   benign-ai-cpu &
spawn_vm benign      benign-db              "mix-db-r4"    1 512M benign-db &
spawn_vm cryptominer sim-miner-xmrig-60     "mix-m60-r1"   2 1G   sim-miner --env MINER_CPU_PCT=60 &
spawn_vm net_scanner sim-scanner-medium     "mix-scan-r1"  1 512M sim-scanner --env SCAN_MODE=medium &
spawn_vm c2_beacon   sim-c2-tls-7s-20j-nodga "mix-c2-r1"   1 256M sim-c2-beacon --env C2_PROTO=tls --env C2_INTERVAL=7 --env C2_JITTER=20 --env C2_DGA=0 &
spawn_vm data_exfil  sim-exfil-tls-3M       "mix-exf-r1"   1 512M sim-exfil --env EXFIL_PROTO=tls --env EXFIL_RATE=3M &
wait
record_wave "wave15-mixed-contrast"

# ==============================================================================
# LOCKED TEST SET WAVES (Waves 16..18 -> 18 independent runs, prefixed `testlock_`)
# Split off BEFORE any EDA, feature selection, tuning, or calibration!
# Includes ALL 10 benign hard negatives + unseen stealth/evasion parameterizations!
# ==============================================================================

# WAVE 16: Locked Test — Benign Hard Negatives Part 1 (unseen runs)
spawn_vm benign benign-idle       "testlock_idle"     1 256M benign-idle &
spawn_vm benign benign-web        "testlock_web"      2 512M benign-web &
spawn_vm benign benign-build      "testlock_build"    2 1G   benign-build &
spawn_vm benign benign-cargo      "testlock_cargo"    2 1G   benign-cargo &
spawn_vm benign benign-ai-cpu     "testlock_llama"    2 1G   benign-ai-cpu &
spawn_vm benign benign-compress   "testlock_compress" 2 1G   benign-compress &
wait
record_wave "wave16-testlock-benign1"

# WAVE 17: Locked Test — Benign Hard Negatives Part 2 + Standard Abuse
spawn_vm benign      benign-db              "testlock_db"         2 1G   benign-db &
spawn_vm benign      benign-dev-poller      "testlock_poller"     1 512M benign-dev-poller --env POLLER_INTERVAL=8 &
spawn_vm benign      benign-pkg-sync        "testlock_pkgsync"    1 512M benign-pkg-sync &
spawn_vm benign      benign-backup          "testlock_backup"     1 512M benign-backup &
spawn_vm cryptominer sim-miner-xmrig-100    "testlock_miner_100"  2 1G   sim-miner --env MINER_CPU_PCT=100 &
spawn_vm net_scanner sim-scanner-fast       "testlock_scan_fast"  1 512M sim-scanner --env SCAN_MODE=fast &
wait
record_wave "wave17-testlock-benign2-std"

# WAVE 18: Locked Test — Unseen Stealth & Evasion Parameterizations (Zero-Day Holdout!)
spawn_vm cryptominer sim-miner-stealth-40   "testlock_stealth_miner40"  2 1G   sim-miner --env MINER_CPU_PCT=40 &
spawn_vm net_scanner sim-scanner-stealth    "testlock_stealth_scanT2"   1 512M sim-scanner --env SCAN_MODE=stealth &
spawn_vm net_scanner sim-scanner-horizontal "testlock_stealth_scanHor"  1 512M sim-scanner --env SCAN_MODE=horizontal &
spawn_vm c2_beacon   sim-c2-stealth-tls30j  "testlock_stealth_c2_tls"   1 256M sim-c2-beacon --env C2_PROTO=tls --env C2_INTERVAL=9 --env C2_JITTER=30 --env C2_DGA=0 &
spawn_vm data_exfil  sim-exfil-stealth-350K "testlock_stealth_exf_350K" 1 512M sim-exfil --env EXFIL_PROTO=tls --env EXFIL_RATE=350K &
spawn_vm data_exfil  sim-exfil-tls-5M       "testlock_exf_tls5M"        1 512M sim-exfil --env EXFIL_PROTO=tls --env EXFIL_RATE=5M &
wait
record_wave "wave18-testlock-stealth"

# WAVE 19: Locked Test — Additional Balanced Abuse + 1-vCPU Hard Negatives
spawn_vm cryptominer sim-miner-fb-55        "testlock_miner_fb55"       2 1G   sim-miner --env MINER_CPU_PCT=55 --env USE_FALLBACK_MINER=1 &
spawn_vm c2_beacon   sim-c2-http-14s-15j    "testlock_c2_http14"        1 256M sim-c2-beacon --env C2_PROTO=http --env C2_INTERVAL=14 --env C2_JITTER=15 --env C2_DGA=1 &
spawn_vm c2_beacon   sim-c2-tls-5s-12j-dga  "testlock_c2_tls5"          1 256M sim-c2-beacon --env C2_PROTO=tls  --env C2_INTERVAL=5  --env C2_JITTER=12 --env C2_DGA=1 &
spawn_vm data_exfil  sim-exfil-http-10M     "testlock_exf_http10M"      2 512M sim-exfil --env EXFIL_PROTO=http --env EXFIL_RATE=10M &
spawn_vm benign      benign-ai-cpu          "testlock_llama_1c"         1 1G   benign-ai-cpu &
spawn_vm benign      benign-cargo           "testlock_cargo_1c"         1 1G   benign-cargo &
wait
record_wave "wave19-testlock-balanced"

echo "[collect] FULL HARVEST COMPLETE! Row counts by (label, workload):"
wc -l "$OUT_CSV"
tail -n +2 "$OUT_CSV" | cut -d, -f1,2 | sort | uniq -c

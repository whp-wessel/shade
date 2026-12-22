#!/usr/bin/env bash
set -euo pipefail

# Download & replay 4 real public network security datasets (zero auth, zero label leakage):
#   1. nesfit/DI-cryptominingdetection (real raw Stratum .pcapng captures)
#   2. CTU-13 (Stratosphere IPS Lab real multi-hour botnet/scan/normal binetflow captures)
#   3. CIC-IDS2017 (HuggingFace c01dsnap/CIC-IDS2017 Parquet shards: PortScan, Bot, Infiltration, Benign)
#   4. UNSW-NB15 (HuggingFace wwydmanski/UNSW-NB15 official train & test Parquet: Recon, Backdoor, Normal)
OUT_DIR="${1:-ml/data/public}"
PY="${SHADE_PYTHON:-ml/.venv/bin/python}"
mkdir -p "$OUT_DIR/ctu13" "$OUT_DIR/cic_ids2017" "$OUT_DIR/unsw_nb15" "$OUT_DIR/benign_samples"

echo "[fetch_public] 1/4 nesfit/DI-cryptominingdetection (raw Stratum .pcapng)..."
if [ ! -d "$OUT_DIR/DI-cryptominingdetection" ]; then
  git clone --depth 1 https://github.com/nesfit/DI-cryptominingdetection.git "$OUT_DIR/DI-cryptominingdetection" 2>&1 || true
fi
curl -fsSL --max-time 25 "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/http.cap" \
  -o "$OUT_DIR/benign_samples/wireshark_http.pcap" 2>/dev/null || true
curl -fsSL --max-time 25 "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/dns.cap" \
  -o "$OUT_DIR/benign_samples/wireshark_dns.pcap" 2>/dev/null || true

echo "[fetch_public] 2/4 CTU-13 binetflow scenarios (42, 43, 44, 46, 50, 51, 52)..."
declare -A CTU_URLS=(
  [42]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/detailed-bidirectional-flow-labels/capture20110810.binetflow"
  [43]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-43/detailed-bidirectional-flow-labels/capture20110811.binetflow"
  [44]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-44/detailed-bidirectional-flow-labels/capture20110812.binetflow"
  [46]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/detailed-bidirectional-flow-labels/capture20110815.binetflow"
  [50]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-50/detailed-bidirectional-flow-labels/capture20110817.binetflow"
  [51]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-51/detailed-bidirectional-flow-labels/capture20110818.binetflow"
  [52]="https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-52/detailed-bidirectional-flow-labels/capture20110818-2.binetflow"
)
for scen in 42 43 44 46 50 51 52; do
  dst="$OUT_DIR/ctu13/ctu13_s${scen}.binetflow"
  if [ ! -s "$dst" ]; then
    echo "  -> Downloading CTU-13 scenario $scen..."
    curl -fL --max-time 180 "${CTU_URLS[$scen]}" -o "$dst" || rm -f "$dst"
  fi
done

echo "[fetch_public] 3/4 CIC-IDS2017 Parquet shards (0..3)..."
for shard in 0 1 2 3; do
  dst="$OUT_DIR/cic_ids2017/shard${shard}.parquet"
  if [ ! -s "$dst" ]; then
    echo "  -> Downloading CIC-IDS2017 shard${shard}.parquet..."
    curl -fL --max-time 180 \
      "https://huggingface.co/api/datasets/c01dsnap/CIC-IDS2017/parquet/default/train/${shard}.parquet" \
      -o "$dst" || rm -f "$dst"
  fi
done

echo "[fetch_public] 4/4 UNSW-NB15 official train & test Parquets..."
for split in train test; do
  dst="$OUT_DIR/unsw_nb15/${split}.parquet"
  if [ ! -s "$dst" ]; then
    echo "  -> Downloading UNSW-NB15 ${split}.parquet..."
    curl -fL --max-time 120 \
      "https://huggingface.co/api/datasets/wwydmanski/UNSW-NB15/parquet/default/${split}/0.parquet" \
      -o "$dst" || rm -f "$dst"
  fi
done

echo "[fetch_public] Running self-test & replaying all 4 public datasets into ml/data/public_net.csv..."
"$PY" ml/pcap_to_features.py --self-test
"$PY" ml/pcap_to_features.py --input-dir "$OUT_DIR" --output-csv ml/data/public_net.csv

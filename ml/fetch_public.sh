#!/usr/bin/env bash
set -euo pipefail

# Download real public PCAP / flow datasets for Network Head training & external benchmarking:
#   1. nesfit/DI-cryptominingdetection (CESNET Stratum cryptomining + benign PCAPs & flow CSVs)
#   2. Public Wireshark/Stratosphere sample PCAPs (scanning / botnet / benign)
OUT_DIR="${1:-ml/data/public}"
mkdir -p "$OUT_DIR"

echo "[fetch_public] Fetching nesfit/DI-cryptominingdetection (GitHub)..."
if [ ! -d "$OUT_DIR/DI-cryptominingdetection" ]; then
  git clone --depth 1 https://github.com/nesfit/DI-cryptominingdetection.git "$OUT_DIR/DI-cryptominingdetection" 2>&1 || \
    echo "[fetch_public] WARN: DI-cryptominingdetection clone failed (offline?)"
fi

echo "[fetch_public] Fetching public Stratosphere / Malware-Traffic / Wireshark PCAP samples..."
mkdir -p "$OUT_DIR/ctu13_samples" "$OUT_DIR/scan_samples" "$OUT_DIR/benign_samples"

# Public small PCAP captures (safe metadata replay only, never executed)
curl -fsSL --max-time 25 "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/http.cap" \
  -o "$OUT_DIR/benign_samples/wireshark_http.pcap" 2>/dev/null || true
curl -fsSL --max-time 25 "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/dns.cap" \
  -o "$OUT_DIR/benign_samples/wireshark_dns.pcap" 2>/dev/null || true

# Check what PCAPs / CSVs were fetched
find "$OUT_DIR" -type f \( -name "*.pcap" -o -name "*.csv" \) | head -n 30
python3 ml/pcap_to_features.py --input-dir "$OUT_DIR" --output-csv ml/data/public_net.csv

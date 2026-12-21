# `shade` — Two-Head Fusion Classifier Evaluation Report

- **Validation Scheme:** `4`-fold `StratifiedGroupKFold` strictly grouped by `run_id` (zero temporal leakage)
- **Live Virtax Dataset:** `273` windows across `36` real-binary Virtax microVM runs
- **Public PCAP/Flow Dataset:** `1094` windows replayed via `ml/pcap_to_features.py`

## Macro F1 Summary (Held-Out Virtax Runs)

| Model Configuration | Macro F1 | Target |
|---|---:|---|
| Network Head only (`model_net.json`) | **0.8353** | — |
| Host-Physics Head only (`model_host_pmu.json`) | **0.9210** | — |
| Host-Physics Fallback (`model_host_nopmu.json`) | **0.9043** | — |
| **Two-Head Fusion (PMU)** | **0.9427** | `>= 0.92` |
| **Two-Head Fusion (No-PMU Fallback)** | **0.9110** | `>= 0.88` |

## Hard-Negative False Positive Rates (Pre-Shadow-Fork)

| Benign Hard-Negative Workload | Windows | FP (PMU) | FPR (PMU) | FP (No-PMU) | FPR (No-PMU) |
|---|---:|---:|---:|---:|---:|
| `benign-ai-cpu` | 21 | 0 | 0.00% | 0 | 0.00% |
| `benign-build` | 27 | 0 | 0.00% | 0 | 0.00% |
| `benign-compress` | 21 | 0 | 0.00% | 2 | 9.52% |
| `benign-dev-poller` | 21 | 0 | 0.00% | 0 | 0.00% |
| `benign-idle` | 14 | 2 | 14.29% | 2 | 14.29% |
| `benign-web` | 21 | 0 | 0.00% | 0 | 0.00% |

## Confusion Matrix (Two-Head Fusion, PMU)

| True \\ Pred | benign | cryptominer | net_scanner | c2_beacon | data_exfil |
|---|---:|---:|---:|---:|---:|
| `benign` | 123 | 0 | 0 | 0 | 2 |
| `cryptominer` | 1 | 38 | 0 | 0 | 1 |
| `net_scanner` | 0 | 0 | 50 | 0 | 0 |
| `c2_beacon` | 3 | 0 | 0 | 25 | 0 |
| `data_exfil` | 6 | 0 | 0 | 0 | 24 |

## External Public PCAP Benchmark (`model_net.json`)
- Windows: `1094` | Classes: `benign, cryptominer` | Grouped CV Macro F1: **0.9988**

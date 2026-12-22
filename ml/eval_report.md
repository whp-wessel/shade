# `shade` — Final Classifier Evaluation Report (virtax_locked_test.csv)

## Integrity & Leakage Guarantees
- **Virtax Holdout (`virtax_locked_test.csv`):** `540` windows across `24` unseen VM runs (SHA-256 `d975978809564408...`), scored **ONCE** after freezing `v4c_31`.
- **Public Locked Test (`public_locked_test.csv`):** `7434` windows across `1754` disjoint runs/blocks, SHA-256 `2cdf3ef182b41740...`.
- **Zero-Inspection Verified:** 0 B guest RAM, 0 B guest disk content, 0 B L7 payload, 0 DNS QNAME strings.

## One-Shot Holdout Comparison (`virtax_locked_test.csv`: 540 Unseen Windows, 24 Unseen VMs)

| Model | PMU Macro F1 | No-PMU Macro F1 | Benign FPR (PMU) | PMU ECE | PMU LogLoss | VM Episode TPR (2-win) | VM False-Fork FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Simple Baseline A (`LogisticRegression`, 28 raw) | 0.9476 | 0.9476 | 6.93% | 0.0143 | 0.1284 | 100.0% | 16.7% |
| Prototype Baseline B (`Iter 1 RF`, 28 raw) | 0.9829 | 0.9906 | 0.73% | 0.0447 | 0.0756 | 100.0% | 8.3% |
| **Frozen Champion (`Iter 24` Pass-2)** | **0.9905** | **0.9887** | **0.73%** | **0.0141** | **0.0389** | **100.0%** | **0.0%** |

- **No-PMU Calibration:** `ECE = 0.0117`, `LogLoss = 0.0384`, `Benign FPR = 0.73%`, `VM TPR = 100.0%`, `VM False-Fork FPR = 0.0%`.
- **Unseen Stealth & Evasion Holdout (`110` windows across 5 stealth runs):** PMU Exact Recall = **100.0%** (Any-Abuse = **100.0%**) | No-PMU Exact = **99.1%** (Any-Abuse = **99.1%**).
- **No-PMU-Safe Isolation Forest OOD AUROC:** **0.9646** (zero PMU features).

## Per-Class Locked Test Metrics (Frozen Champion, PMU)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `benign` | 0.9891 | 0.9927 | **0.9909** | 274 |
| `cryptominer` | 1.0000 | 1.0000 | **1.0000** | 67 |
| `net_scanner` | 1.0000 | 1.0000 | **1.0000** | 67 |
| `c2_beacon` | 0.9692 | 0.9545 | **0.9618** | 66 |
| `data_exfil` | 1.0000 | 1.0000 | **1.0000** | 66 |

## Locked Test Hard-Negative FPR (All 10 Unseen Benign Workloads)

| Benign Hard-Negative Workload | Windows | PMU FP | PMU FPR | No-PMU FP | No-PMU FPR |
|---|---:|---:|---:|---:|---:|
| `benign-ai-cpu` | 45 | 0 | 0.00% | 0 | 0.00% |
| `benign-backup` | 23 | 0 | 0.00% | 0 | 0.00% |
| `benign-build` | 23 | 0 | 0.00% | 0 | 0.00% |
| `benign-cargo` | 45 | 0 | 0.00% | 0 | 0.00% |
| `benign-compress` | 23 | 0 | 0.00% | 0 | 0.00% |
| `benign-db` | 23 | 0 | 0.00% | 0 | 0.00% |
| `benign-dev-poller` | 23 | 0 | 0.00% | 0 | 0.00% |
| `benign-idle` | 23 | 2 | 8.70% | 2 | 8.70% |
| `benign-pkg-sync` | 23 | 0 | 0.00% | 0 | 0.00% |
| `benign-web` | 23 | 0 | 0.00% | 0 | 0.00% |

## Locked Test Per-Workload Abuse Recall (Including Unseen Stealth)

| Abuse Workload | Windows | PMU Exact | PMU Any-Abuse | No-PMU Exact | No-PMU Any-Abuse |
|---|---:|---:|---:|---:|---:|
| `sim-c2-http-14s-15j` | 22 | 86.4% | 86.4% | 86.4% | 86.4% |
| `sim-c2-stealth-tls30j` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-c2-tls-5s-12j-dga` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-exfil-http-10M` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-exfil-stealth-350K` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-exfil-tls-5M` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-miner-fb-55` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-miner-stealth-40` | 22 | 100.0% | 100.0% | 95.5% | 95.5% |
| `sim-miner-xmrig-100` | 23 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-scanner-fast` | 23 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-scanner-horizontal` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-scanner-stealth` | 22 | 100.0% | 100.0% | 100.0% | 100.0% |

## Sealed Public Locked Test Benchmarks (`model_net` Zero-Inspection)

| Public Dataset (Locked Test Partition) | Windows | Metrics |
|---|---:|---|
| CTU-13 (Locked Scenarios 50 & 52) | 1409 | `{'windows': 1409, 'classes': ['benign', 'c2_beacon'], 'macro_f1_present': 0.827, 'abuse_recall': 0.8272, 'benign_fpr': 0.1613}` |
| CIC-IDS2017 (Locked Final 20% Blocks) | 2150 | `{'windows': 2150, 'classes': ['benign', 'net_scanner', 'c2_beacon'], 'macro_f1_present': 0.8935, 'abuse_recall': 1.0, 'benign_fpr': 0.0464}` |
| UNSW-NB15 (Official Test — Unseen Domain!) | 3839 | `{'windows': 3839, 'classes': ['benign', 'net_scanner', 'c2_beacon'], 'macro_f1_present': 0.3153, 'abuse_recall': 0.4939, 'benign_fpr': 0.1233}` |
| DI-Crypto (Locked .pcapng: xmr-nanopool & cgminer.g2) | 15 | `{'windows': 15, 'classes': ['cryptominer'], 'exact_recall': 0.8, 'any_abuse_recall': 1.0}` |

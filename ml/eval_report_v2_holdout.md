# `shade` — Final Classifier Evaluation Report (virtax_v2_holdout.csv)

## Integrity & Leakage Guarantees
- **Virtax Holdout (`virtax_v2_holdout.csv`):** `276` windows across `15` unseen VM runs (SHA-256 `06e73637c95297a2...`), scored **ONCE** after freezing `v4c_31`.
- **Public Locked Test (`public_locked_test.csv`):** `7434` windows across `1754` disjoint runs/blocks, SHA-256 `2cdf3ef182b41740...`.
- **Zero-Inspection Verified:** 0 B guest RAM, 0 B guest disk content, 0 B L7 payload, 0 DNS QNAME strings.

## One-Shot Holdout Comparison (`virtax_v2_holdout.csv`: 276 Unseen Windows, 15 Unseen VMs)

| Model | PMU Macro F1 | No-PMU Macro F1 | Benign FPR (PMU) | PMU ECE | PMU LogLoss | VM Episode TPR (2-win) | VM False-Fork FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Simple Baseline A (`LogisticRegression`, 28 raw) | 0.7913 | 0.7913 | 8.60% | 0.0931 | 0.5494 | 100.0% | 20.0% |
| Prototype Baseline B (`Iter 1 RF`, 28 raw) | 0.8553 | 0.8553 | 0.00% | 0.1321 | 0.4293 | 100.0% | 0.0% |
| **Frozen Champion (`Iter 24` Pass-2)** | **0.8553** | **0.8553** | **0.00%** | **0.0597** | **0.4527** | **100.0%** | **0.0%** |

- **No-PMU Calibration:** `ECE = 0.0578`, `LogLoss = 0.4120`, `Benign FPR = 0.00%`, `VM TPR = 100.0%`, `VM False-Fork FPR = 0.0%`.
- **Unseen Stealth & Evasion Holdout (`72` windows across 5 stealth runs):** PMU Exact Recall = **97.2%** (Any-Abuse = **97.2%**) | No-PMU Exact = **97.2%** (Any-Abuse = **97.2%**).
- **No-PMU-Safe Isolation Forest OOD AUROC:** **0.9489** (zero PMU features).

## Per-Class Locked Test Metrics (Frozen Champion, PMU)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| `benign` | 0.9894 | 1.0000 | **0.9947** | 186 |
| `cryptominer` | 1.0000 | 1.0000 | **1.0000** | 18 |
| `net_scanner` | 1.0000 | 1.0000 | **1.0000** | 18 |
| `c2_beacon` | 0.4706 | 0.8889 | **0.6154** | 18 |
| `data_exfil` | 1.0000 | 0.5000 | **0.6667** | 36 |

## Locked Test Hard-Negative FPR (All 10 Unseen Benign Workloads)

| Benign Hard-Negative Workload | Windows | PMU FP | PMU FPR | No-PMU FP | No-PMU FPR |
|---|---:|---:|---:|---:|---:|
| `benign-ai-cpu` | 19 | 0 | 0.00% | 0 | 0.00% |
| `benign-backup` | 18 | 0 | 0.00% | 0 | 0.00% |
| `benign-build` | 18 | 0 | 0.00% | 0 | 0.00% |
| `benign-cargo` | 19 | 0 | 0.00% | 0 | 0.00% |
| `benign-compress` | 19 | 0 | 0.00% | 0 | 0.00% |
| `benign-db` | 19 | 0 | 0.00% | 0 | 0.00% |
| `benign-dev-poller` | 18 | 0 | 0.00% | 0 | 0.00% |
| `benign-idle` | 19 | 0 | 0.00% | 0 | 0.00% |
| `benign-idle-os` | 19 | 0 | 0.00% | 0 | 0.00% |
| `benign-web` | 18 | 0 | 0.00% | 0 | 0.00% |

## Locked Test Per-Workload Abuse Recall (Including Unseen Stealth)

| Abuse Workload | Windows | PMU Exact | PMU Any-Abuse | No-PMU Exact | No-PMU Any-Abuse |
|---|---:|---:|---:|---:|---:|
| `sim-ai-agent-pwned` | 18 | 0.0% | 100.0% | 0.0% | 100.0% |
| `sim-c2-tls-12s-30j-nodga` | 18 | 88.9% | 88.9% | 88.9% | 88.9% |
| `sim-exfil-tls-350K` | 18 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-miner-xmrig-40` | 18 | 100.0% | 100.0% | 100.0% | 100.0% |
| `sim-scanner-stealth` | 18 | 100.0% | 100.0% | 100.0% | 100.0% |

## Sealed Public Locked Test Benchmarks (`model_net` Zero-Inspection)

| Public Dataset (Locked Test Partition) | Windows | Metrics |
|---|---:|---|
| CTU-13 (Locked Scenarios 50 & 52) | 1409 | `{'windows': 1409, 'classes': ['benign', 'c2_beacon'], 'macro_f1_present': 0.827, 'abuse_recall': 0.8272, 'benign_fpr': 0.1613}` |
| CIC-IDS2017 (Locked Final 20% Blocks) | 2150 | `{'windows': 2150, 'classes': ['benign', 'net_scanner', 'c2_beacon'], 'macro_f1_present': 0.8935, 'abuse_recall': 1.0, 'benign_fpr': 0.0464}` |
| UNSW-NB15 (Official Test — Unseen Domain!) | 3839 | `{'windows': 3839, 'classes': ['benign', 'net_scanner', 'c2_beacon'], 'macro_f1_present': 0.3153, 'abuse_recall': 0.4939, 'benign_fpr': 0.1233}` |
| DI-Crypto (Locked .pcapng: xmr-nanopool & cgminer.g2) | 15 | `{'windows': 15, 'classes': ['cryptominer'], 'exact_recall': 0.8, 'any_abuse_recall': 1.0}` |

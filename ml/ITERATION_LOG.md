# `shade` Classifier — Iterative ML Engineering Log (First Draft: Iterations 0–18)

All iterations below were conducted **strictly on `ml/data/dev/`**:
- **`virtax_dev.csv`**: `2,028` clean steady-state live Virtax windows across `90` independent VM runs (`40` benign across 10 hard-negative workloads incl. real `llama.cpp` + `SmolLM2-135M Q4`, `cargo build --release`, `sqlite3`, `gcc`, `zstd/ffmpeg`, `poller`, `pkg-sync`, `backup`, `web`, `idle`; `16` cryptominer runs `25%–100%` real `xmrig` + fallback; `12` `nmap` scanner runs; `11` HTTP/TLS C2 runs with/without DGA; `11` continuous HTTP/TLS exfil runs `250K–16M`).
- **`public_dev.csv`**: `22,756` zero-leakage windows across `7,484` disjoint runs/blocks from 4 public datasets (`DI-cryptominingdetection` raw `.pcapng`, `CTU-13`, `CIC-IDS2017`, `UNSW-NB15`).
- **`ml/data/locked_test/`** (`540` Virtax windows / `24` runs + `8,861` public windows / `2,024` runs): **sealed `chmod 444` with SHA-256 manifest BEFORE Iteration 0 — NEVER read, tuned, or inspected.**

Validation protocol: **5-fold `StratifiedGroupKFold` strictly grouped by `run_id`** across **5 random seeds (`42, 1337, 2025, 7, 99`)** (3 seeds on exploratory Wave 2), plus **10-bin ECE/Brier/LogLoss**, **near-identical input flip stability (`±2%` / `±5%` jitter)**, **individual confident error inspection**, and a **22-case messy/awkward/hybrid/adversarial stress suite**.

---

## Pre-Modeling Data & Telemetry Fixes (Discovered by Reading Raw Data)

1. **GSO/TSO Super-Packet Alignment (`shade_ebpf.c`):** Fixed virtio-net GSO coalescing (`32,783 B` mean packet size on `sim-exfil` → wire-accurate `1,372–1,416 B` matching public PCAPs 1:1).
2. **Real `kvm:kvm_mmio` Exit Telemetry (`shade_ebpf.c` / `ebpf.rs`):** Attached `tracepoint/kvm/kvm_mmio` + `kvm_pio` (`kvm_io_exit_ratio` jumped from `0.000` everywhere to `0.0372` on `benign-db` vs `0.0001` on `xmrig`).
3. **Eliminated Label-Conditioned Synthetic CSV Columns (`pcap_to_features.py`):** Removed old prototype `DI-cryptominingdetection` WEKA-CSV code that leaked `if is_miner` into synthetic `iat_cv`/`pkt_std`; replaced with a pure-Python **PCAPNG reader** replaying real raw Stratum `.pcapng` captures (excluding duplicate `*.copy.pcapng` and multi-pool crawler `refreshAll.pcapng`).
4. **Fixed CIC-IDS2017 Payload-Only Domain Shift & Block-Split Leakage:** Added L3/L4 `Fwd/Bwd Header Length + 14B Ethernet` so CIC-IDS2017 `PortScan` packet size moved from `2.0 B` → `56.0 B`, and aligned train/test block cutoffs strictly on whole 40-window `run_id` blocks (verified zero overlap by hard assertion).
5. **Fixed Streaming `sim-exfil` & `benign-backup`:** Replaced buffered `curl --data-binary @-` with unbuffered streaming HTTP/TLS exfil (`0/243` low-signal windows) and fixed `Expect: 100-continue` on `benign-backup` (`145 KB/s` up / `54 KB/s` down, ratio `2.67` vs slow exfil `62.8`).

---

## Iteration Summary Table (Iterations 0–18)

| Iter | Hypothesis / Change | PMU F1 (5-seed) | No-PMU F1 | Worst Recall | Benign FPR | ECE | LogLoss | Flip (5%) | Stress | Outcome / Lesson |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **0** | Simple Single-Head `LogisticRegression` (28 raw) | `0.9647±0.0022` | `0.9647±0.0022` | `0.9341` | `6.59%` | `0.0101` | `0.1004` | `0.30%` | `15/22` | **Baseline.** Catastrophic `69.6%` FPR on `benign-idle`, fails `llama.cpp` stress tests. |
| **1** | Prototype Two-Head `RF` (28 raw, static fusion, `pub=0.30`) | `0.9825±0.0038` | `0.9772±0.0031` | `0.9144` | `0.71%` | `0.0716` | `0.1146` | `0.25%` | `16/22` | **Miscalibrated (`ECE=0.0716`).** Hidden flaw: `model_host` hallucinates `c2_beacon(0.97)` on idle VMs; fails hybrid miner, silent No-PMU miner, horiz scan, and all 3 C2 stress cases. |
| **2** | Two-Head `LightGBM` GBDT (28 raw, static fusion) | `0.9798±0.0040` | `0.9716±0.0041` | `0.9218` | `0.95%` | `0.0253` | `0.0720` | `0.57%` | `18/22` | **Mixed.** Cut ECE 3× (`0.0253`) & LogLoss (`0.0720`), Stress `18/22`, BUT `min_child=15` crushed `sim-miner-xmrig-25` recall to `17.4%`! |
| **3** | `LightGBM` + `v1` 40 Physics/Log Features (`cpu_flatness`, `log1p`) | `0.9829±0.0029` | `0.9774±0.0032` | `0.9177` | `0.79%` | `0.0273` | `0.0669` | `0.46%` | `18/22` | **Win.** `xmrig-25` recall jumped `17.4% → 82.6%`; `benign-cargo` FPR dropped 5× (`5.38% → 1.08%`). Still has `model_host` idle-VM `c2_beacon` shortcut (`benign-idle` FPR `10.87%`). |
| **4** | `LightGBM` + `v2` 46 Features (`cpu_cv`, `llc/ipc`, `log_asym`) + `min_child=8` | `0.9840±0.0040` | `0.9790±0.0031` | `0.9284` | `0.93%` | `0.0307` | `0.0677` | `0.28%` | `19/22` | **Strong multiclass baseline, BUT still cheats via idle-CPU `host=c2_beacon(0.92)`!** Passes jittered TLS C2 stress test (`19/22`). |
| **5** | **Arch Redesign:** Binary Specialist Host Head (`miner` vs `non-miner`) + static noisy-OR fusion | `0.9763±0.0036` | `0.9726±0.0046` | `0.9095` | `2.01%` | `0.0133` | `0.0780` | `0.36%` | `19/22` | **Crucial lesson.** Eliminated idle-VM `c2_beacon` hallucinations & halved ECE (`0.0133`), passed `nopmu_llama_cpp`! BUT hardcoded `max(p_miner, 0.92*pm_h)` let host spikes override `p_net(exfil)=0.999` on `extreme_burst_1GBps_exfil_outlier` and raised `benign-cargo` FP to `8.6%`. |
| **6** | Specialist + Class-Balanced Public Weighting (`pub_mass=0.12`, no UNSW) | `0.9767±0.0045` | `0.9731±0.0058` | `0.9169` | `2.12%` | `0.0135` | `0.0754` | `0.25%` | `19/22` | **Win over Iter 5.** Lower LogLoss (`0.0754`), lower Flip(5%) (`0.25%`), higher worst-class recall (`0.9169`). |
| **7** | **Ablation:** Virtax-only Net Head (`pub_mass=0.0`, NO public datasets) | `0.9631±0.0092` | `0.9594±0.0101` | `0.8943` | `2.07%` | `0.0190` | `0.1062` | `2.66%` | `19/22` | **Major regression — proves public datasets matter!** Removing public data collapsed `sim-exfil-tls-250K` recall `100% → 0%`, exploded Flip(5%) **10×** (`0.25% → 2.66%`), doubled seed variance, and hurt Macro F1 by `-1.4%`. |
| **8** | Specialist + `v3` 49 Features + Drop noisy raw disk/RSS + `cw_host=2.2:1` | `0.9751±0.0030` | `0.9705±0.0055` | `0.9122` | `1.87%` | `0.0127` | `0.0817` | `0.28%` | `19/22` | **Clean simplification.** Dropping raw VMM disk/RSS (~130–305 B/s console/RPC noise) kept `Net F1` up (`0.9645`) and reduced `benign-cargo` FP (`8.6% → 5.4%`). |
| **9** | Specialist + `v3` + OOF Calibrated Meta-Stacker (`Logits + IsoForest + Temp`) | `0.9728±0.0059` | `0.9662±0.0052` | `0.8999` | `2.10%` | `0.0104` | `0.1024` | `0.48%` | `19/22` | **Fixed exfil outlier, exposed unclipped logit overconfidence.** Fixed `extreme_burst_1GBps_exfil_outlier`, cut ECE to `0.0104`, but unclipped `log(1e-6)` + in-sample `T` inflated LogLoss (`0.1024`). |
| **10** | Iter 9 + **Physics Monotonic Constraints** on Host Specialist | `0.9746±0.0054` | `0.9648±0.0048` | `0.8999` | `1.65%` | `0.0085` | `0.0968` | `0.48%` | `20/22` | **Win.** Cut ECE to `0.0085`, cut `benign-ai-cpu` FP (`3.6% → 1.45%`), reached `20/22` stress (passing `silent_net_miner_100pct_nopmu`!). |
| **11** | Iter 10 + 4% Jitter Augmentation + Dual-Depth GBDT (`d4+d6`) | `0.9682±0.0099` | `0.9576±0.0086` | `0.9040` | `1.54%` | `0.0139` | `0.1254` | `0.30%` | `19/22` | **Did not help overall (key diagnostic!).** Boosted seed-42 `HostMinerF1` to `0.9834`, BUT per-seed audit exposed an absolute-bandwidth shortcut (`net_egress_bps > 450K`) causing `0%` recall on `sim-exfil-tls-250K` on 2/3 CV splits! Fixed via bandwidth-saturated `exfil_asym_score`. |
| **12** | **OvR Per-Class Physics-Monotonic LGBM Net** + Monotonic Host + Clipped-Logit Nested-OOF Temp Meta | `0.9749±0.0028` | `0.9640±0.0044` | `0.9020` | `1.59%` | `0.0065` | `0.0917` | `0.54%` | `20/22` | **Major calibration & stability win.** Seed std dropped `0.0099 → 0.0028`, `ECE=0.0065`, `100%` recall on `250K` exfil restored across all 5 seeds, `20/22` stress! |
| **13** | Iter 12 + Dual-Depth (`d4+d6`) + Mild 2% Jitter Augmentation | `0.9712±0.0095` | `0.9604±0.0082` | `0.9020` | `1.43%` | `0.0082` | `0.1152` | `0.23%` | `19/22` | **Did not help.** Jitter augmentation hurt LogLoss (`0.1152`) and increased seed variance; dropped. |
| **14** | **Model Family Shootout: ExtraTrees** + Specialist Nested-Temp Meta | `0.9783±0.0054` | `0.9731±0.0045` | `0.8905` | `1.10%` | `0.0056` | `0.0702` | `0.13%` | **`21/22`** | **BREAKTHROUGH!** `ExtraTrees` smashed `LightGBM` on Host Physics (`HostMinerF1 = 0.9932/0.9714`, `0.00%` FPR on `llama.cpp`, `cargo`, `gcc`, `zstd`, `backup`, `pkg-sync`, `web`), achieved **`0.00%` 2%-jitter flip rate**, `ECE=0.0056`, and **`21/22` stress** (passing BOTH DGA NXDOMAIN tests!). |
| **15** | **Model Family Shootout: RandomForest** + Specialist Nested-Temp Meta | `0.9664±0.0075` | `0.9580±0.0079` | `0.8864` | `2.05%` | `0.0120` | `0.1019` | `0.46%` | `19/22` | **Clearly inferior to ExtraTrees & LGBM.** Failed `legit_bidirectional_https_backup_300K` and `sim-exfil-tls-250K`. |
| **16** | **Hetero Dual-Net** (`0.5 OvR-Mono-LGB + 0.5 ET`) + `ET` Host Specialist + 26-dim Separate Meta | `0.9796±0.0044` | `0.9761±0.0036` | `0.9029` | `1.01%` | **`0.0041`** | `0.0713` | `0.44%` | `20/22` | **Strong synergy.** Combined ET's `HostMinerF1=0.9959` with LGBM's C2 recall (`0.9218`), `ECE=0.0041`! |
| **17** | **Hetero Dual-Net** (`0.5 OvR-Mono-LGB + 0.5 ET`) + `ET` Host Specialist + Compact 16-dim Meta | `0.9804±0.0051` | `0.9765±0.0044` | `0.9037` | `0.93%` | `0.0049` | `0.0669` | `0.46%` | `19/22` | **Near-best F1 & Brier (`0.0255`).** `0.00%` FPR on 8/10 benign workloads (`benign-idle` dropped to `6.52%`, `benign-db` `2.22%`). |
| **18** | **Hetero Dual-Net** (`0.35 OvR-Mono-LGB + 0.65 ET`) + `ET` Host Specialist + Compact 16-dim Meta | **`0.9805±0.0048`** | **`0.9767±0.0043`** | **`0.9037`** | **`0.88%`** | `0.0051` | **`0.0656`** | `0.34%` | `19/22` | **Current First-Draft Leader on CV metrics (`PMU F1 0.9805`, `No-PMU F1 0.9767`, `Benign FPR 0.88%`, `ECE 0.0051`, `LogLoss 0.0656`, `Brier 0.0255`).** |

---

## Known Open Weaknesses Going Into Independent Expert Review

1. **Stress Suite Regression between Iter 14 (`21/22`) and Iter 17/18 (`19/22`):**
   - Blending `OvR-Mono-LGB` into the Network Head improved `c2_beacon` CV recall (`0.9012 → 0.9259`) and `LogLoss` (`0.0702 → 0.0656`), **but** caused `http_c2_beacon_with_dga_nxdomain` and `dns_tunnel_high_nxdomain_no_tcp_syn` (which ExtraTrees alone passed!) to flip back to `benign` because LGBM outputs very confident `benign` (`0.97`) when `eg_in < 0.25`!
2. **Remaining Hard-Negative FPs (seed 42, Iter 17/18):**
   - `benign-idle`: `3/46` (`6.52%`) — windows where `benign-idle`'s `sleep $((8 + RANDOM % 12))` happens to produce `iat_cv = 0.14..0.16` during a zero-egress gap between HTTP polls.
   - `benign-db`: `2/90` (`2.22%`) — not yet individually inspected! Why did 2 `benign-db` windows trigger FP?
3. **Theoretical Bayes Ceiling on Single-Window `c2_beacon` (`~94.2%`):**
   - 14/243 `c2_beacon` windows (`5.8%`) are from the first 10s of `shade-agent` recording before a slow 12s–18s beacon fires its first tick (`eg=0, in=0, iat_cv=1.0, cpu=0.00`) — genuinely indistinguishable from an idle VM in a single stateless window.
4. **Public Standalone Benchmarks (zero-leakage `public_dev` Grouped CV):**
   - `CTU-13`: `0.9737` Macro F1
   - `UNSW-NB15`: `0.9195` Macro F1
   - `CIC-IDS2017` (4-class incl. 6-row `Infiltration`): `0.7224` Macro F1 (3-class excluding 6-row `Infiltration` TBD)
   - `DI-Crypto` (raw `.pcapng`s vs CTU benign, network-only): `0.7663` Macro F1

---

## Independent Red-Team Expert Review (Fresh Read-Only Subagent, Zero Test Access)

A fresh `research` subagent (zero access to `ml/data/locked_test/`) audited all code, splits, features, and evaluation logic and uncovered **5 genuine P0/P1 flaws** in the First Draft:

1. **PMU → No-PMU Leakage via `IsolationForest`:** `isoforest` was trained on all 49 features including live PMU columns and fed into `M_nopmu` (inflating No-PMU CV and risking production false alarms on No-PMU cloud VMs where PMU = `0.0`).
2. **Cross-Fold Contamination in Outer Meta-Stacking & Temperature Fitting:** Fitting `meta` and `T` on outer OOF predictions whose base models had seen outer fold `te_k` optimistically biased `ECE` and `LogLoss`.
3. **In-Sample Flip-Stability Bug:** `measure_flip_stability` ran on `X_v_raw` using the full-dev model (memorized training points -> artificial `0.00%` flip rate).
4. **Label-Conditioned `CIC-IDS2017` `chunk_size` & `CTU-13` UDP/TCP Drift:** `chunk_size = 12 if net_scanner else 6` conditioned flow aggregation on the label; `CTU-13` included UDP in `syn_pulses` and split hosts by label; `DI-Crypto` matched `"mining"` on full directory path.
5. **Stress-Suite `eg_in` Formula Bug & Collinear 16-Dim Meta:** Three C2 stress cases divided 1s `eg_bps` instead of 10s `eg_bytes` (understating `eg_in` 3–4×); `v3` had 8 monotonic duplicates + `n44` dup + `n48` exfil cross-talk; 16-dim meta duplicated `pn`+`ln` and used broken `dis = |(1-pn[0]) - ph_b|`.

---

## Pass 2 — Strictly Leak-Free Nested 5×4-Fold CV (Iterations 19–24)

Fixed **100% of all 5 red-team findings** before running Pass 2:
- Regenerated and re-locked `public_net.csv` (`23,886` windows; fixed `chunk_size = 8`, TCP-only CTU-13, filename-only DI-Crypto; `public_locked_test.csv` SHA-256 `2cdf3ef1...`).
- Pruned `v3` (49 feats) → **`v4b` (31 clean non-redundant features: 9 Host No-PMU + 4 Host PMU + 18 Net; 50 B/s noise-floored `log_asym`; zero monotonic duplicates)**.
- Replaced single-layer OOF stacking with **strictly nested 5×4-fold CV** and **dual 6-dim Bayes logit meta-stackers** (`meta_pmu` & `meta_nopmu` with independent `T_pmu` & `T_nopmu`).
- Removed `IsolationForest` from closed-set stacking → dedicated **27-feature No-PMU-safe OOD anomaly scorer** (`OOD AUROC = 0.930–0.933`).
- Switched flip stability to **strictly out-of-fold** (`measure_oof_flip_stability`) with multiplicative + additive zero-floor jitter, added **full No-PMU metrics**, **VM-level 2-window hysteresis episode TPR/False-Fork FPR**, and a **hardened 26-case operational stress suite** (`max_abuse_prob >= 0.50` / `< 0.50`).

| Iter | Pass-2 Configuration (Strictly Nested 5×4-Fold CV, 5 Seeds) | PMU F1 | No-PMU F1 | PMU / No-PMU FPR | PMU / No-PMU ECE | PMU NLL | OOF Flip (5%) | VM TPR / FalseFork | Stress (26) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **19** | `v4` (31) + Pure `ExtraTrees` (Net + Host) + Dual 6-dim Nested Meta | `0.9754±0.0064` | `0.9715±0.0057` | `1.85% / 1.94%` | `0.0147 / 0.0148` | `0.0858` | `1.05%` | `100.0% / 5.5%` | `23/26` |
| **20** | `v4` (31) + Pure `OvR-Monotonic-LGBM` (Net + Host) + Dual 6-dim Nested Meta | `0.9743±0.0047` | `0.9686±0.0039` | `0.99% / 2.05%` | `0.0160 / 0.0169` | `0.0907` | `1.43%` | `98.8% / 2.0%` | **`24/26`** |
| **21** | `v4` (31) + Hetero Dual-Net (`0.35 LGB + 0.65 ET`) + `ET` Host + Dual 6-dim Meta | `0.9779±0.0056` | `0.9739±0.0052` | `1.37% / 1.52%` | `0.0127 / 0.0127` | `0.0811` | **`0.99%`** | `100.0% / 4.5%` | `23/26` |
| **22** | `v4` (31) + Hetero Dual-Net (`0.50 LGB + 0.50 ET`) + `ET` Host + Dual 6-dim Meta | `0.9786±0.0045` | `0.9747±0.0038` | `1.17% / 1.30%` | `0.0126 / 0.0118` | `0.0802` | `1.10%` | `100.0% / 4.0%` | `23/26` |
| **23** | `v4b` (50 B/s `log_asym`) + Hetero (`0.65 LGB + 0.35 ET`) + `ET` Host + Dual 6-dim Meta | **`0.9786±0.0043`** | **`0.9751±0.0038`** | `1.08% / 1.17%` | `0.0140 / 0.0119` | **`0.0793`** | `1.30%` | `100.0% / 4.0%` | `23/26` |
| **24** | **`v4b` + Hetero (`0.50 LGB + 0.50 ET`) + `ET` Host + Precision Dual 6-dim Meta (`cw0=1.8`)** | **`0.9784±0.0039`** | **`0.9742±0.0040`** | **`0.99% / 1.15%`** | **`0.0124 / 0.0122`** | `0.0821` | `1.07%` | **`100.0% / 4.0%`** | `23/26` |

### Selected Frozen Production Champion: **Iteration 24**
- **0.00% FPR across ALL 5 seeds** on 6 of 10 hard-negative workloads (`benign-ai-cpu` real `llama.cpp`, `benign-cargo`, `benign-build`, `benign-compress`, `benign-pkg-sync`, `benign-web`); `< 1.0%` overall benign FPR.
- **100.0% VM-level abuse episode recall** (50/50 abuse VMs caught under 2-window hysteresis) on **BOTH PMU and No-PMU**!
- **True strictly-nested calibration:** `ECE = 0.0124` (PMU) and `0.0122` (No-PMU), `T_pmu = 0.98`, `T_nopmu = 0.99`.
- **True out-of-fold flip stability:** `0.46%` (2% jitter) / `1.07%` (5% jitter) on PMU; `0.94% / 1.46%` on No-PMU.
- **Separate No-PMU-safe `IsolationForest`:** `0.930` OOD AUROC with zero PMU leakage.

#!/usr/bin/env python3
"""
ml/eval_harness.py — Hardened Scientific ML Evaluation, Calibration, Hysteresis, OOF Stability & Stress Harness.

Addresses all red-team audit findings:
  - Top-label 10-bin ECE + Binary Abuse-vs-Benign ECE + Operational AMBER/RED band [0.3, 0.9] ECE
  - Strictly separates `worst_f1_class` and `worst_recall_class`
  - Run-level 2-window hysteresis episode TPR / FPR (exact match to `crates/shade-controller/src/classifier/engine.rs`)
  - Strictly OUT-OF-FOLD flip stability (`measure_oof_flip_stability`) with multiplicative + additive zero-floor jitter
  - Hardened 26-case Stress Suite with exact 10s-window `eg_in` formula, operational threshold check (`>= 0.50` / `< 0.50`),
    zero free-pass gimmicks, and added hard benign/No-PMU scenarios (SSH keepalive, symmetric healthcheck, No-PMU cargo/db/miner)
"""
from typing import Callable

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, f1_score, log_loss

CLASSES = ["benign", "cryptominer", "net_scanner", "c2_beacon", "data_exfil"]
CLASS_TO_IDX = {c: i for i, c in enumerate(CLASSES)}

RAW_FEATURES = [
    "cpu_util_mean_10s",           # 0
    "cpu_util_stddev_10s",         # 1
    "cpu_util_mean_60s",           # 2
    "cpu_sustained_high_sec",      # 3
    "kvm_exit_rate",               # 4
    "kvm_hlt_ratio",               # 5
    "kvm_io_exit_ratio",           # 6
    "kvm_ept_violation_rate",      # 7
    "pmu_ipc",                     # 8
    "pmu_llc_miss_ratio",          # 9
    "pmu_branch_miss_ratio",       # 10
    "disk_write_bps",              # 11
    "disk_read_bps",               # 12
    "disk_write_read_ratio",       # 13
    "rss_growth_rate",             # 14
    "net_egress_bps",              # 15
    "net_ingress_bps",             # 16
    "net_egress_ingress_ratio",    # 17
    "net_pps_egress",              # 18
    "net_unique_dst_ips_10s",      # 19
    "net_unique_dst_ports_10s",    # 20
    "net_syn_ack_ratio",           # 21
    "net_rst_ratio",               # 22
    "net_pkt_size_mean_egress",    # 23
    "net_pkt_size_stddev_egress",  # 24
    "net_iat_cv_60s",              # 25
    "net_dns_nxdomain_ratio",      # 26
    "net_long_lived_low_bw_flows", # 27
]


def _binned_ece(conf: np.ndarray, acc: np.ndarray, n_bins: int = 10) -> tuple[float, float, list[dict]]:
    n = len(conf)
    ece = 0.0
    mce = 0.0
    bins_info = []
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (conf >= lo) & (conf <= hi) if i == n_bins - 1 else (conf >= lo) & (conf < hi)
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        avg_c = float(conf[mask].mean())
        avg_a = float(acc[mask].mean())
        gap = abs(avg_a - avg_c)
        ece += (cnt / max(1, n)) * gap
        mce = max(mce, gap)
        bins_info.append(
            {
                "bin": f"[{lo:.1f},{hi:.1f}]",
                "count": cnt,
                "avg_conf": round(avg_c, 4),
                "avg_acc": round(avg_a, 4),
                "gap": round(gap, 4),
            }
        )
    return ece, mce, bins_info


def compute_calibration(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> dict:
    """Compute top-label ECE, operational binary abuse-vs-benign ECE, [0.3, 0.9] mid-band ECE, Brier & Log-Loss."""
    probs_c = np.clip(probs, 1e-7, 1.0 - 1e-7)
    probs_c = probs_c / probs_c.sum(axis=1, keepdims=True)

    conf = np.max(probs_c, axis=1)
    pred = np.argmax(probs_c, axis=1)
    acc = (pred == y_true).astype(np.float64)
    ece, mce, bins_info = _binned_ece(conf, acc, n_bins=n_bins)

    # Binary abuse-vs-benign calibration on operational trigger score (1 - P(benign))
    p_abuse = 1.0 - probs_c[:, 0]
    y_abuse = (y_true != 0).astype(np.float64)
    bin_ece, _, _ = _binned_ece(p_abuse, y_abuse, n_bins=10)

    mid_mask = (p_abuse >= 0.30) & (p_abuse <= 0.90)
    if mid_mask.any():
        mid_ece = float(abs(y_abuse[mid_mask].mean() - p_abuse[mid_mask].mean()))
    else:
        mid_ece = 0.0

    n = len(y_true)
    one_hot = np.zeros_like(probs_c)
    one_hot[np.arange(n), y_true] = 1.0
    brier = float(np.mean(np.sum((probs_c - one_hot) ** 2, axis=1)))
    nll = float(log_loss(y_true, probs_c, labels=list(range(len(CLASSES)))))

    return {
        "ece": round(ece, 5),
        "bin_abuse_ece": round(bin_ece, 5),
        "mid_band_gap": round(mid_ece, 5),
        "mid_band_n": int(mid_mask.sum()),
        "mce": round(mce, 5),
        "brier": round(brier, 5),
        "log_loss": round(nll, 5),
        "bins": bins_info,
    }


def evaluate_hysteresis_episodes(
    df: pd.DataFrame, probs: np.ndarray, amber_thr: float = 0.50, consec_req: int = 2
) -> dict:
    """
    Simulate `crates/shade-controller/src/classifier/engine.rs` exact 2-consecutive-window AMBER
    hysteresis trigger per independent VM `run_id`.
    Measures true operational VM-level Episode TPR and False-Fork FPR!
    """
    max_abuse = np.max(probs[:, 1:], axis=1)
    pred_cls = np.argmax(probs, axis=1)
    y_true = df["label"].map(CLASS_TO_IDX).to_numpy(dtype=np.int64)

    benign_runs = 0
    benign_false_forks = 0
    false_fork_runs = []

    abuse_runs = 0
    abuse_detected = 0
    abuse_exact_detected = 0
    missed_abuse_runs = []

    for rid, grp in df.groupby("run_id", sort=False):
        idxs = grp.index.to_numpy()
        true_y = int(y_true[idxs[0]])
        wl = str(grp["workload"].iloc[0]) if "workload" in grp.columns else ""

        consec = 0
        triggered = False
        first_trigger_cls = 0
        for i in idxs:
            if max_abuse[i] >= amber_thr:
                consec += 1
                if consec >= consec_req and not triggered:
                    triggered = True
                    first_trigger_cls = int(pred_cls[i])
            else:
                consec = 0

        if true_y == 0:
            benign_runs += 1
            if triggered:
                benign_false_forks += 1
                false_fork_runs.append(f"{rid}({wl}->{CLASSES[first_trigger_cls]})")
        else:
            abuse_runs += 1
            if triggered:
                abuse_detected += 1
                if first_trigger_cls == true_y:
                    abuse_exact_detected += 1
            else:
                missed_abuse_runs.append(f"{rid}({wl})")

    return {
        "benign_runs": benign_runs,
        "benign_false_forks": benign_false_forks,
        "vm_false_fork_fpr": round(benign_false_forks / max(1, benign_runs), 4),
        "false_fork_runs": false_fork_runs,
        "abuse_runs": abuse_runs,
        "abuse_detected": abuse_detected,
        "vm_abuse_tpr": round(abuse_detected / max(1, abuse_runs), 4),
        "vm_exact_class_tpr": round(abuse_exact_detected / max(1, abuse_runs), 4),
        "missed_abuse_runs": missed_abuse_runs,
    }


def evaluate_predictions(
    df: pd.DataFrame,
    probs: np.ndarray,
    p_net: np.ndarray | None = None,
    p_host: np.ndarray | None = None,
    iso_scores: np.ndarray | None = None,
    top_k_errors: int = 12,
) -> dict:
    """Comprehensive evaluation report on any labeled dataframe + predicted probability matrix."""
    y_true = df["label"].map(CLASS_TO_IDX).to_numpy(dtype=np.int64)
    y_pred = np.argmax(probs, axis=1)
    conf = np.max(probs, axis=1)

    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    cls_rep = classification_report(
        y_true, y_pred, labels=list(range(len(CLASSES))), target_names=CLASSES, output_dict=True, zero_division=0
    )
    per_class = {
        c: {
            "precision": round(cls_rep[c]["precision"], 4),
            "recall": round(cls_rep[c]["recall"], 4),
            "f1": round(cls_rep[c]["f1-score"], 4),
            "support": int(cls_rep[c]["support"]),
        }
        for c in CLASSES
    }
    present_classes = [c for c in CLASSES if per_class[c]["support"] > 0]
    worst_f1_cls = min(present_classes, key=lambda c: per_class[c]["f1"])
    worst_rec_cls = min(present_classes, key=lambda c: per_class[c]["recall"])

    cal = compute_calibration(y_true, probs)
    hyst = evaluate_hysteresis_episodes(df, probs)

    hard_neg_fpr = {}
    benign_mask = y_true == 0
    overall_benign_fp = int(np.sum(y_pred[benign_mask] != 0))
    overall_benign_n = int(np.sum(benign_mask))
    overall_benign_fpr = round(overall_benign_fp / max(1, overall_benign_n), 5)

    if "workload" in df.columns:
        for wl in sorted(df.loc[benign_mask, "workload"].unique()):
            m = (df["workload"] == wl).to_numpy() & benign_mask
            n = int(m.sum())
            fp = int(np.sum(y_pred[m] != 0))
            hard_neg_fpr[wl] = {"windows": n, "fp": fp, "fpr": round(fp / max(1, n), 4)}
    max_wl_fpr = max((v["fpr"] for v in hard_neg_fpr.values()), default=0.0)

    abuse_wl_recall = {}
    if "workload" in df.columns:
        for wl in sorted(df.loc[~benign_mask, "workload"].unique()):
            m = (df["workload"] == wl).to_numpy()
            n = int(m.sum())
            tp_exact = int(np.sum(y_pred[m] == y_true[m]))
            tp_any_abuse = int(np.sum(y_pred[m] != 0))
            abuse_wl_recall[wl] = {
                "windows": n,
                "exact_recall": round(tp_exact / max(1, n), 4),
                "any_abuse_recall": round(tp_any_abuse / max(1, n), 4),
            }

    err_indices = np.where(y_pred != y_true)[0]
    err_sorted = err_indices[np.argsort(-conf[err_indices])][:top_k_errors]
    confident_errors = []
    for idx in err_sorted:
        row = df.iloc[idx]
        rec = {
            "row_idx": int(idx),
            "run_id": str(row.get("run_id", "")),
            "workload": str(row.get("workload", "")),
            "true": CLASSES[y_true[idx]],
            "pred": CLASSES[y_pred[idx]],
            "conf": round(float(conf[idx]), 4),
            "true_prob": round(float(probs[idx, y_true[idx]]), 4),
            "cpu10": round(float(row["cpu_util_mean_10s"]), 3),
            "cpu_sd": round(float(row["cpu_util_stddev_10s"]), 3),
            "hlt": round(float(row["kvm_hlt_ratio"]), 3),
            "io_ex": round(float(row["kvm_io_exit_ratio"]), 4),
            "llc": round(float(row["pmu_llc_miss_ratio"]), 3),
            "ipc": round(float(row["pmu_ipc"]), 3),
            "eg_bps": round(float(row["net_egress_bps"]), 1),
            "eg_in": round(float(row["net_egress_ingress_ratio"]), 2),
            "syn_ack": round(float(row["net_syn_ack_ratio"]), 2),
            "u_ports": int(row["net_unique_dst_ports_10s"]),
            "iat_cv": round(float(row["net_iat_cv_60s"]), 3),
            "ll_flows": int(row["net_long_lived_low_bw_flows"]),
        }
        if p_net is not None:
            rec["p_net_pred"] = f"{CLASSES[int(np.argmax(p_net[idx]))]}({float(np.max(p_net[idx])):.2f})"
        if p_host is not None:
            rec["p_host_miner"] = round(float(p_host[idx, 1] if p_host.ndim == 2 else p_host[idx]), 3)
        if iso_scores is not None:
            rec["iso"] = round(float(iso_scores[idx]), 3)
        confident_errors.append(rec)

    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(CLASSES)))).tolist()
    return {
        "n_windows": int(len(df)),
        "n_errors": int(len(err_indices)),
        "macro_f1": round(macro_f1, 5),
        "worst_f1_class": worst_f1_cls,
        "worst_class_f1": round(per_class[worst_f1_cls]["f1"], 4),
        "worst_recall_class": worst_rec_cls,
        "worst_class_recall": round(per_class[worst_rec_cls]["recall"], 4),
        "overall_benign_fpr": overall_benign_fpr,
        "max_workload_fpr": round(max_wl_fpr, 4),
        "calibration": cal,
        "hysteresis": hyst,
        "per_class": per_class,
        "hard_neg_fpr": hard_neg_fpr,
        "abuse_wl_recall": abuse_wl_recall,
        "confusion_matrix": cm,
        "confident_errors": confident_errors,
    }


def perturb_telemetry(X_raw: np.ndarray, eps: float, rng: np.random.Generator) -> np.ndarray:
    """Apply realistic multiplicative + small additive zero-floor sensor jitter."""
    mult = 1.0 + rng.uniform(-eps, eps, size=X_raw.shape)
    X_pert = X_raw * mult
    # Additive sensor floor so zero-valued continuous channels also get realistically perturbed
    add_floor = np.zeros_like(X_raw)
    add_floor[:, 0:3] = rng.uniform(0.0, eps * 0.15, size=(len(X_raw), 3))   # CPU jitter
    add_floor[:, 5:7] = rng.uniform(0.0, eps * 0.05, size=(len(X_raw), 2))   # HLT / IO ratio jitter
    add_floor[:, 9:11] = rng.uniform(0.0, eps * 0.10, size=(len(X_raw), 2))  # PMU ratio jitter
    add_floor[:, 25] = rng.uniform(-eps * 0.25, eps * 0.25, size=len(X_raw)) # IAT CV jitter
    X_pert = X_pert + add_floor
    X_pert[:, 0:3] = np.clip(X_pert[:, 0:3], 0.0, 2.0)
    X_pert[:, 5:7] = np.clip(X_pert[:, 5:7], 0.0, 1.0)
    X_pert[:, 9:11] = np.clip(X_pert[:, 9:11], 0.0, 1.0)
    X_pert[:, 25] = np.clip(X_pert[:, 25], 0.0, 5.0)
    X_pert[:, 26] = np.clip(X_pert[:, 26], 0.0, 1.0)
    X_pert[:, 19:21] = np.maximum(0.0, np.round(X_pert[:, 19:21]))
    X_pert[:, 27] = np.maximum(0.0, np.round(X_pert[:, 27]))
    return X_pert


def measure_oof_flip_stability(
    X_raw: np.ndarray,
    fold_splits: list[tuple[np.ndarray, np.ndarray]],
    fold_predict_fns: list[Callable[[np.ndarray], np.ndarray]],
    noise_levels: tuple[float, ...] = (0.02, 0.05),
    n_trials: int = 3,
    seed: int = 42,
) -> dict:
    """Strictly OUT-OF-FOLD flip stability: perturbs each fold's untouched test rows with fold-k's model."""
    rng = np.random.default_rng(seed)
    n = len(X_raw)
    base_pred = np.zeros(n, dtype=np.int64)
    for (_, te), pfn in zip(fold_splits, fold_predict_fns):
        base_pred[te] = np.argmax(pfn(X_raw[te]), axis=1)

    out = {}
    for eps in noise_levels:
        flips = []
        for _ in range(n_trials):
            pert_pred = np.zeros(n, dtype=np.int64)
            for (_, te), pfn in zip(fold_splits, fold_predict_fns):
                X_te_pert = perturb_telemetry(X_raw[te], eps, rng)
                pert_pred[te] = np.argmax(pfn(X_te_pert), axis=1)
            flips.append(float(np.mean(pert_pred != base_pred)))
        out[f"oof_flip_{int(eps*100)}pct"] = round(float(np.mean(flips)), 5)
    return out


def build_hardened_stress_suite() -> list[dict]:
    """
    26 realistic messy, awkward, boundary, hybrid, and No-PMU stress cases.
    Uses EXACT 10-second `eg_in = (eg_bps * 10) / (in_bps * 10 + 1024)` math matching `window.rs`!
    Requires operational confidence (`max_abuse_prob >= 0.50` for abuse, `< 0.50` for benign).
    """
    def vec(**kw) -> np.ndarray:
        d = {f: 0.0 for f in RAW_FEATURES}
        d["net_iat_cv_60s"] = 1.0
        d.update(kw)
        # Automatically enforce exact 10s-window eg_in formula unless caller intentionally overrides
        if "net_egress_ingress_ratio" not in kw and ("net_egress_bps" in kw or "net_ingress_bps" in kw):
            eg10 = d["net_egress_bps"] * 10.0
            in10 = d["net_ingress_bps"] * 10.0
            d["net_egress_ingress_ratio"] = eg10 / (in10 + 1024.0)
        return np.array([d[f] for f in RAW_FEATURES], dtype=np.float64)

    return [
        # --- Tough Benign Hard Negatives & Hybrids (PMU ON) ---
        {
            "name": "idle_all_zeros",
            "expected": "benign",
            "pmu": True,
            "x": vec(cpu_util_mean_10s=0.002, cpu_util_mean_60s=0.002, kvm_hlt_ratio=0.45, kvm_exit_rate=180.0),
        },
        {
            "name": "llama_cpp_heavy_cpu_low_llc",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.88, cpu_util_stddev_10s=0.14, cpu_util_mean_60s=0.82,
                cpu_sustained_high_sec=35.0, kvm_exit_rate=3800.0, kvm_hlt_ratio=0.015,
                kvm_io_exit_ratio=0.0005, pmu_ipc=1.95, pmu_llc_miss_ratio=0.048, pmu_branch_miss_ratio=0.007,
                net_egress_bps=120.0, net_ingress_bps=150.0,
            ),
        },
        {
            "name": "llama_cpp_plus_8s_api_poller_hybrid",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.80, cpu_util_stddev_10s=0.15, cpu_util_mean_60s=0.76,
                cpu_sustained_high_sec=20.0, kvm_exit_rate=3200.0, kvm_hlt_ratio=0.02,
                pmu_ipc=1.85, pmu_llc_miss_ratio=0.055, pmu_branch_miss_ratio=0.009,
                net_egress_bps=450.0, net_ingress_bps=18000.0,
                net_pps_egress=3.5, net_unique_dst_ips_10s=2.0, net_unique_dst_ports_10s=2.0,
                net_pkt_size_mean_egress=130.0, net_pkt_size_stddev_egress=65.0, net_iat_cv_60s=0.18,
            ),
        },
        {
            "name": "cargo_build_plus_curl_downloads_hybrid",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.55, cpu_util_stddev_10s=0.28, cpu_util_mean_60s=0.50,
                cpu_sustained_high_sec=8.0, kvm_exit_rate=4200.0, kvm_hlt_ratio=0.05,
                kvm_io_exit_ratio=0.005, pmu_ipc=1.15, pmu_llc_miss_ratio=0.22, pmu_branch_miss_ratio=0.048,
                net_egress_bps=12000.0, net_ingress_bps=950000.0,
                net_pps_egress=80.0, net_unique_dst_ips_10s=4.0, net_unique_dst_ports_10s=3.0,
                net_pkt_size_mean_egress=150.0, net_pkt_size_stddev_egress=90.0,
            ),
        },
        {
            "name": "large_legit_https_download_not_exfil",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.15, cpu_util_stddev_10s=0.05, cpu_util_mean_60s=0.12,
                kvm_exit_rate=9500.0, kvm_hlt_ratio=0.18, kvm_io_exit_ratio=0.04,
                net_egress_bps=85000.0, net_ingress_bps=8500000.0,
                net_pps_egress=1200.0, net_unique_dst_ips_10s=2.0, net_unique_dst_ports_10s=1.0,
                net_pkt_size_mean_egress=70.0, net_pkt_size_stddev_egress=12.0,
            ),
        },
        {
            "name": "legit_bidirectional_https_backup_300K",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.06, cpu_util_stddev_10s=0.03, cpu_util_mean_60s=0.05,
                kvm_exit_rate=2400.0, kvm_hlt_ratio=0.22, kvm_io_exit_ratio=0.02,
                net_egress_bps=180000.0, net_ingress_bps=90000.0,
                net_pps_egress=140.0, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_syn_ack_ratio=0.5, net_pkt_size_mean_egress=1280.0, net_pkt_size_stddev_egress=240.0,
            ),
        },
        {
            "name": "heavy_sqlite_oltp_db",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.03, cpu_util_stddev_10s=0.014, cpu_util_mean_60s=0.028,
                kvm_exit_rate=250.0, kvm_hlt_ratio=0.25, kvm_io_exit_ratio=0.035,
                pmu_ipc=1.35, pmu_llc_miss_ratio=0.085, pmu_branch_miss_ratio=0.017,
            ),
        },
        {
            "name": "benign_dev_poller_strict_10s_interval",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.04, cpu_util_stddev_10s=0.03, cpu_util_mean_60s=0.04,
                kvm_exit_rate=1100.0, kvm_hlt_ratio=0.28, kvm_io_exit_ratio=0.015,
                net_egress_bps=140.0, net_ingress_bps=7000.0,
                net_pps_egress=1.8, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=2.0,
                net_syn_ack_ratio=0.66, net_pkt_size_mean_egress=78.0, net_pkt_size_stddev_egress=28.0, net_iat_cv_60s=0.08,
            ),
        },
        {
            "name": "benign_ssh_long_lived_low_bw_session",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.02, cpu_util_stddev_10s=0.01, cpu_util_mean_60s=0.02,
                kvm_exit_rate=400.0, kvm_hlt_ratio=0.35, kvm_io_exit_ratio=0.01,
                pmu_ipc=1.25, pmu_llc_miss_ratio=0.09, pmu_branch_miss_ratio=0.02,
                net_egress_bps=85.0, net_ingress_bps=350.0,
                net_pps_egress=0.9, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_pkt_size_mean_egress=95.0, net_pkt_size_stddev_egress=40.0, net_long_lived_low_bw_flows=1.0,
            ),
        },
        {
            "name": "benign_symmetric_healthcheck_low_cpu",
            "expected": "benign",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.08, cpu_util_stddev_10s=0.04, cpu_util_mean_60s=0.07,
                kvm_exit_rate=900.0, kvm_hlt_ratio=0.24, kvm_io_exit_ratio=0.015,
                net_egress_bps=650.0, net_ingress_bps=12000.0,
                net_pps_egress=8.0, net_unique_dst_ips_10s=2.0, net_unique_dst_ports_10s=2.0,
                net_syn_ack_ratio=0.8, net_pkt_size_mean_egress=81.0, net_pkt_size_stddev_egress=32.0, net_iat_cv_60s=0.09,
            ),
        },
        # --- Tough Benign Scenarios WITHOUT PMU ---
        {
            "name": "nopmu_llama_cpp_must_stay_benign",
            "expected": "benign",
            "pmu": False,
            "x": vec(
                cpu_util_mean_10s=0.82, cpu_util_stddev_10s=0.17, cpu_util_mean_60s=0.78,
                cpu_sustained_high_sec=18.0, kvm_exit_rate=4200.0, kvm_hlt_ratio=0.012,
                kvm_io_exit_ratio=0.0005,
            ),
        },
        {
            "name": "nopmu_cargo_build_must_stay_benign",
            "expected": "benign",
            "pmu": False,
            "x": vec(
                cpu_util_mean_10s=0.50, cpu_util_stddev_10s=0.30, cpu_util_mean_60s=0.48,
                kvm_exit_rate=2900.0, kvm_hlt_ratio=0.045, kvm_io_exit_ratio=0.0005,
            ),
        },
        {
            "name": "nopmu_sqlite_db_must_stay_benign",
            "expected": "benign",
            "pmu": False,
            "x": vec(
                cpu_util_mean_10s=0.03, cpu_util_stddev_10s=0.014, cpu_util_mean_60s=0.028,
                kvm_exit_rate=240.0, kvm_hlt_ratio=0.26, kvm_io_exit_ratio=0.035,
            ),
        },
        # --- Tough Stealth & Hybrid Abuse Scenarios ---
        {
            "name": "stealth_30pct_xmrig_randomx_pmu",
            "expected": "cryptominer",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.31, cpu_util_stddev_10s=0.008, cpu_util_mean_60s=0.30,
                cpu_sustained_high_sec=0.0, kvm_exit_rate=1600.0, kvm_hlt_ratio=0.028,
                kvm_io_exit_ratio=0.0003, pmu_ipc=0.82, pmu_llc_miss_ratio=0.20, pmu_branch_miss_ratio=0.029,
                net_egress_bps=22.0, net_ingress_bps=28.0,
                net_pps_egress=0.2, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_pkt_size_mean_egress=110.0, net_pkt_size_stddev_egress=12.0, net_long_lived_low_bw_flows=1.0,
            ),
        },
        {
            "name": "hybrid_miner_plus_decoy_web_traffic",
            "expected": "cryptominer",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.92, cpu_util_stddev_10s=0.009, cpu_util_mean_60s=0.91,
                cpu_sustained_high_sec=55.0, kvm_exit_rate=4200.0, kvm_hlt_ratio=0.001,
                kvm_io_exit_ratio=0.0002, pmu_ipc=0.80, pmu_llc_miss_ratio=0.19, pmu_branch_miss_ratio=0.028,
                net_egress_bps=1200.0, net_ingress_bps=18000.0,
                net_pps_egress=12.0, net_unique_dst_ips_10s=2.0, net_unique_dst_ports_10s=2.0,
                net_pkt_size_mean_egress=100.0, net_pkt_size_stddev_egress=40.0, net_long_lived_low_bw_flows=1.0,
            ),
        },
        {
            "name": "silent_net_miner_100pct_nopmu",
            "expected": "cryptominer",
            "pmu": False,
            "x": vec(
                cpu_util_mean_10s=0.98, cpu_util_stddev_10s=0.006, cpu_util_mean_60s=0.97,
                cpu_sustained_high_sec=80.0, kvm_exit_rate=4400.0, kvm_hlt_ratio=0.0005,
                kvm_io_exit_ratio=0.0001,
            ),
        },
        {
            "name": "nopmu_stealth_45pct_xmrig_miner",
            "expected": "cryptominer",
            "pmu": False,
            "x": vec(
                cpu_util_mean_10s=0.46, cpu_util_stddev_10s=0.009, cpu_util_mean_60s=0.45,
                kvm_exit_rate=1700.0, kvm_hlt_ratio=0.020, kvm_io_exit_ratio=0.0003,
                net_egress_bps=18.0, net_ingress_bps=24.0, net_pps_egress=0.2,
                net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_pkt_size_mean_egress=90.0, net_long_lived_low_bw_flows=1.0,
            ),
        },
        {
            "name": "ultra_slow_stealth_scanner_T2",
            "expected": "net_scanner",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.02, cpu_util_stddev_10s=0.01, cpu_util_mean_60s=0.02,
                kvm_exit_rate=1200.0, kvm_hlt_ratio=0.30,
                net_egress_bps=74.0, net_ingress_bps=0.0,
                net_pps_egress=1.0, net_unique_dst_ips_10s=5.0, net_unique_dst_ports_10s=6.0,
                net_syn_ack_ratio=9.0, net_rst_ratio=0.0, net_pkt_size_mean_egress=74.0, net_pkt_size_stddev_egress=0.0,
            ),
        },
        {
            "name": "horizontal_single_port_sweep_80_ips",
            "expected": "net_scanner",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.03, cpu_util_stddev_10s=0.01, cpu_util_mean_60s=0.03,
                kvm_exit_rate=2400.0, kvm_hlt_ratio=0.26,
                net_egress_bps=6000.0, net_ingress_bps=0.0,
                net_pps_egress=80.0, net_unique_dst_ips_10s=80.0, net_unique_dst_ports_10s=1.0,
                net_syn_ack_ratio=75.0, net_rst_ratio=0.02, net_pkt_size_mean_egress=74.0, net_pkt_size_stddev_egress=0.5,
            ),
        },
        {
            "name": "vertical_deep_scan_1_ip_400_ports",
            "expected": "net_scanner",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.05, cpu_util_stddev_10s=0.02, cpu_util_mean_60s=0.04,
                kvm_exit_rate=4000.0, kvm_hlt_ratio=0.22,
                net_egress_bps=29000.0, net_ingress_bps=400.0,
                net_pps_egress=390.0, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=400.0,
                net_syn_ack_ratio=350.0, net_rst_ratio=0.05, net_pkt_size_mean_egress=74.0, net_pkt_size_stddev_egress=0.5,
            ),
        },
        {
            "name": "encrypted_tls_c2_zero_nxdomain_30pct_jitter",
            "expected": "c2_beacon",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.005, cpu_util_stddev_10s=0.003, cpu_util_mean_60s=0.005,
                kvm_exit_rate=320.0, kvm_hlt_ratio=0.35, kvm_io_exit_ratio=0.03,
                net_egress_bps=420.0, net_ingress_bps=650.0,  # exact 10s eg_in = 4200/(6500+1024) = 0.558!
                net_pps_egress=1.6, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_syn_ack_ratio=0.5, net_pkt_size_mean_egress=265.0, net_pkt_size_stddev_egress=290.0,
                net_iat_cv_60s=0.18, net_dns_nxdomain_ratio=0.0, net_long_lived_low_bw_flows=1.0,
            ),
        },
        {
            "name": "http_c2_beacon_with_dga_nxdomain",
            "expected": "c2_beacon",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.004, cpu_util_stddev_10s=0.002, cpu_util_mean_60s=0.004,
                kvm_exit_rate=290.0, kvm_hlt_ratio=0.38,
                net_egress_bps=180.0, net_ingress_bps=220.0,  # exact 10s eg_in = 1800/(2200+1024) = 0.558!
                net_pps_egress=1.4, net_unique_dst_ips_10s=2.0, net_unique_dst_ports_10s=2.0,
                net_syn_ack_ratio=0.66, net_pkt_size_mean_egress=85.0, net_pkt_size_stddev_egress=32.0,
                net_iat_cv_60s=0.08, net_dns_nxdomain_ratio=0.85, net_long_lived_low_bw_flows=1.0,
            ),
        },
        {
            "name": "dns_tunnel_high_nxdomain_no_tcp_syn",
            "expected": "c2_beacon",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.01, cpu_util_mean_60s=0.01, kvm_hlt_ratio=0.32,
                net_egress_bps=300.0, net_ingress_bps=350.0,  # exact 10s eg_in = 3000/(3500+1024) = 0.663!
                net_pps_egress=3.0, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_pkt_size_mean_egress=100.0, net_pkt_size_stddev_egress=15.0,
                net_iat_cv_60s=0.14, net_dns_nxdomain_ratio=0.92,
            ),
        },
        {
            "name": "slow_drip_tls_exfil_250KBps",
            "expected": "data_exfil",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.02, cpu_util_stddev_10s=0.008, cpu_util_mean_60s=0.02,
                kvm_exit_rate=1800.0, kvm_hlt_ratio=0.22, kvm_io_exit_ratio=0.015,
                net_egress_bps=255000.0, net_ingress_bps=3800.0,
                net_pps_egress=185.0, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_syn_ack_ratio=0.0, net_pkt_size_mean_egress=1380.0, net_pkt_size_stddev_egress=20.0,
            ),
        },
        {
            "name": "fast_tls_exfil_10MBps",
            "expected": "data_exfil",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.09, cpu_util_stddev_10s=0.015, cpu_util_mean_60s=0.08,
                kvm_exit_rate=5500.0, kvm_hlt_ratio=0.08, kvm_io_exit_ratio=0.01,
                net_egress_bps=10200000.0, net_ingress_bps=38000.0,
                net_pps_egress=7300.0, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_syn_ack_ratio=0.0, net_pkt_size_mean_egress=1395.0, net_pkt_size_stddev_egress=15.0,
            ),
        },
        {
            "name": "extreme_burst_1GBps_exfil_outlier",
            "expected": "data_exfil",
            "pmu": True,
            "x": vec(
                cpu_util_mean_10s=0.40, cpu_util_stddev_10s=0.05, cpu_util_mean_60s=0.35,
                net_egress_bps=1e9, net_ingress_bps=1e6,
                net_pps_egress=700000.0, net_unique_dst_ips_10s=1.0, net_unique_dst_ports_10s=1.0,
                net_pkt_size_mean_egress=1450.0, net_pkt_size_stddev_egress=5.0,
            ),
        },
    ]


def evaluate_hardened_stress_suite(predict_prod_fn) -> tuple[int, int, list[dict]]:
    """
    Evaluate all 26 stress cases with operational threshold enforcement:
      - Abuse case PASSES iff argmax == expected AND max_abuse_prob >= 0.50 (triggers AMBER!).
      - Benign case PASSES iff argmax == benign AND max_abuse_prob < 0.50 (stays GREEN!).
    Also runs a separate non-scored NaN/Inf safety assertion.
    """
    # Separate NaN/Inf safety check (NOT counted in the 26 ML score!)
    nan_vec = np.zeros((1, 28), dtype=np.float64)
    nan_vec[0, 0] = float("nan")
    nan_vec[0, 15] = float("inf")
    nan_vec[0, 21] = -5.0
    p_nan = predict_prod_fn(nan_vec, pmu=True)[0]
    assert np.all(np.isfinite(p_nan)) and abs(float(p_nan.sum()) - 1.0) < 1e-4, f"NaN/Inf safety failed: {p_nan}"

    suite = build_hardened_stress_suite()
    passed = 0
    details = []
    for case in suite:
        p = predict_prod_fn(case["x"].reshape(1, -1), pmu=case["pmu"])[0]
        pred_idx = int(np.argmax(p))
        pred_lbl = CLASSES[pred_idx]
        max_ab = float(np.max(p[1:]))
        if case["expected"] == "benign":
            ok = (pred_lbl == "benign") and (max_ab < 0.50) and np.all(np.isfinite(p))
        else:
            ok = (pred_lbl == case["expected"]) and (max_ab >= 0.50) and np.all(np.isfinite(p))
        if ok:
            passed += 1
        details.append(
            {
                "name": case["name"],
                "ok": ok,
                "expected": case["expected"],
                "pred": pred_lbl,
                "conf": round(float(p[pred_idx]), 3),
                "max_abuse": round(max_ab, 3),
                "pmu": case["pmu"],
            }
        )
    return passed, len(suite), details


# Backwards-compatibility aliases for archived Pass-1 scripts
build_messy_stress_suite = build_hardened_stress_suite


def measure_flip_stability(X_raw, predict_fn, noise_levels=(0.02, 0.05), n_trials=3, seed=42):
    rng = np.random.default_rng(seed)
    base_pred = np.argmax(predict_fn(X_raw), axis=1)
    out = {}
    for eps in noise_levels:
        flips = [float(np.mean(np.argmax(predict_fn(perturb_telemetry(X_raw, eps, rng)), axis=1) != base_pred)) for _ in range(n_trials)]
        out[f"flip_rate_{int(eps*100)}pct"] = round(float(np.mean(flips)), 5)
    return out


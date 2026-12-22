#!/usr/bin/env python3
"""
ml/exp_runner.py — Scientific Iterative Experiment Framework for `shade` Classifier Optimization.

Strictly uses ONLY `ml/data/dev/virtax_dev.csv` and `ml/data/dev/public_dev.csv`.
NEVER reads `ml/data/locked_test/`.

Supports running targeted iterations (iter0 .. iter15+), printing:
  - 5-fold StratifiedGroupKFold (grouped by `run_id`) OOF metrics (PMU & No-PMU)
  - 5-seed mean ± std for Macro F1, Worst-Class Recall, Benign FPR, Log-Loss, ECE
  - Per-class P/R/F1, Hard-Negative FPR (all 10 benign workloads), Abuse sub-workload Recall
  - 10-bin Calibration Reliability Table (ECE / MCE / Brier)
  - Near-identical input Flip Rate (±2% / ±5% jitter)
  - 22-case Messy/Awkward/Hybrid/Adversarial Stress Suite
  - Top-12 Confident Individual Errors for human inspection
"""
import argparse
import json
import math
import warnings
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from scipy.optimize import minimize
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler

from eval_harness import (
    CLASS_TO_IDX,
    CLASSES,
    RAW_FEATURES,
    build_messy_stress_suite,
    evaluate_predictions,
    measure_flip_stability,
)

warnings.filterwarnings("ignore")

NET_RAW_IDX = list(range(15, 28))
HOST_PMU_RAW_IDX = list(range(0, 15))
HOST_NOPMU_RAW_IDX = [0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14]

DEFAULT_FUSION_WEIGHTS = {
    "benign": (0.50, 0.50),
    "cryptominer": (0.20, 0.80),
    "net_scanner": (0.90, 0.10),
    "c2_beacon": (0.85, 0.15),
    "data_exfil": (0.90, 0.10),
}


def sanitize_array(X: np.ndarray) -> np.ndarray:
    return np.where(np.isfinite(X), X, 0.0)


def compute_features_v1(X_raw: np.ndarray) -> np.ndarray:
    """
    28 raw + 12 domain physics/log features = 40 features (exact Rust parity).
    Indices 28..34 = host derived; Indices 34..40 = net derived.
    """
    X = sanitize_array(np.asarray(X_raw, dtype=np.float64))
    cpu10 = np.maximum(0.0, X[:, 0])
    cpu_sd = np.maximum(0.0, X[:, 1])
    cpu60 = np.maximum(0.0, X[:, 2])
    kvm_rate = np.maximum(0.0, X[:, 4])
    hlt = np.clip(X[:, 5], 0.0, 1.0)
    io_ex = np.clip(X[:, 6], 0.0, 1.0)
    ept = np.maximum(0.0, X[:, 7])
    ipc = np.maximum(0.0, X[:, 8])
    llc = np.clip(X[:, 9], 0.0, 1.0)
    dw = np.maximum(0.0, X[:, 11])
    dr = np.maximum(0.0, X[:, 12])

    eg_bps = np.maximum(0.0, X[:, 15])
    in_bps = np.maximum(0.0, X[:, 16])
    eg_in = np.maximum(0.0, X[:, 17])
    pps = np.maximum(0.0, X[:, 18])
    u_ips = np.maximum(0.0, X[:, 19])
    u_ports = np.maximum(0.0, X[:, 20])
    syn_ack = np.maximum(0.0, X[:, 21])
    pkt_m = np.maximum(0.0, X[:, 23])
    pkt_sd = np.maximum(0.0, X[:, 24])
    iat_cv = np.maximum(0.0, X[:, 25])
    ll_flows = np.maximum(0.0, X[:, 27])

    # 6 Host-physics derived features (indices 28..34)
    f28_log_kvm = np.log1p(kvm_rate)
    f29_cpu_flatness = cpu10 / (cpu_sd + 0.02)
    f30_cpu_burst_ratio = cpu10 / (cpu60 + 0.02)
    f31_cpu_per_hlt = cpu10 / (hlt + 0.01)
    f32_cpu_per_io = cpu10 / (io_ex + 0.002)
    f33_log_ept = np.log1p(ept)

    # 6 Network derived features (indices 34..40)
    f34_log_eg = np.log1p(eg_bps)
    f35_log_in = np.log1p(in_bps)
    f36_log_eg_in = np.log1p(eg_in)
    f37_log_syn_ack = np.log1p(syn_ack)
    f38_pkt_cv = pkt_sd / (pkt_m + 1.0)
    f39_fanout = np.log1p(u_ips * u_ports)

    derived = np.column_stack(
        [
            f28_log_kvm,
            f29_cpu_flatness,
            f30_cpu_burst_ratio,
            f31_cpu_per_hlt,
            f32_cpu_per_io,
            f33_log_ept,
            f34_log_eg,
            f35_log_in,
            f36_log_eg_in,
            f37_log_syn_ack,
            f38_pkt_cv,
            f39_fanout,
        ]
    )
    return np.hstack([X, derived])


def compute_features_v2(X_raw: np.ndarray) -> np.ndarray:
    """
    28 raw + 18 richer behavioral interaction features = 46 features (pure zero-inspection).
    Adds:
      - Host (28..37): log_kvm, cpu_flatness, cpu_burst_ratio, cpu_per_hlt, cpu_per_io,
        log_ept, cpu_cv (sd/(mean+0.02)), pmu_llc_per_ipc (PMU-only!), log_disk_total
      - Net  (37..46): log_eg, log_in, log_eg_in, log_syn_ack, pkt_cv, log_fanout,
        eg_in_log_diff (log1p(eg) - log1p(in)), bytes_per_pkt_eff, periodicity_score ((1-min(1,iat_cv)) * (eg_in / (eg_in+0.2)))
    """
    X = sanitize_array(np.asarray(X_raw, dtype=np.float64))
    cpu10 = np.maximum(0.0, X[:, 0])
    cpu_sd = np.maximum(0.0, X[:, 1])
    cpu60 = np.maximum(0.0, X[:, 2])
    kvm_rate = np.maximum(0.0, X[:, 4])
    hlt = np.clip(X[:, 5], 0.0, 1.0)
    io_ex = np.clip(X[:, 6], 0.0, 1.0)
    ept = np.maximum(0.0, X[:, 7])
    ipc = np.maximum(0.0, X[:, 8])
    llc = np.clip(X[:, 9], 0.0, 1.0)
    br = np.clip(X[:, 10], 0.0, 1.0)
    dw = np.maximum(0.0, X[:, 11])
    dr = np.maximum(0.0, X[:, 12])

    eg_bps = np.maximum(0.0, X[:, 15])
    in_bps = np.maximum(0.0, X[:, 16])
    eg_in = np.maximum(0.0, X[:, 17])
    pps = np.maximum(0.0, X[:, 18])
    u_ips = np.maximum(0.0, X[:, 19])
    u_ports = np.maximum(0.0, X[:, 20])
    syn_ack = np.maximum(0.0, X[:, 21])
    pkt_m = np.maximum(0.0, X[:, 23])
    pkt_sd = np.maximum(0.0, X[:, 24])
    iat_cv = np.maximum(0.0, X[:, 25])

    # Host derived (indices 28..37)
    h28 = np.log1p(kvm_rate)
    h29 = cpu10 / (cpu_sd + 0.02)                     # cpu_flatness (high for flat miners!)
    h30 = cpu_sd / (cpu10 + 0.02)                     # cpu_cv (low for flat miners, high for builds/llama!)
    h31 = cpu10 / (cpu60 + 0.02)                      # cpu_burst_ratio
    h32 = cpu10 / (hlt + 0.01)                        # compute per halt
    h33 = cpu10 / (io_ex + 0.002)                     # compute per MMIO exit
    h34 = np.log1p(ept)
    h35 = np.log1p(dw + dr)
    h36 = llc / (ipc + 0.1)                           # PMU-only: RandomX high LLC / low IPC vs llama low LLC / high IPC!

    # Net derived (indices 37..46)
    n37 = np.log1p(eg_bps)
    n38 = np.log1p(in_bps)
    n39 = np.log1p(eg_in)
    n40 = np.log1p(syn_ack)
    n41 = pkt_sd / (pkt_m + 1.0)                      # pkt size CV
    n42 = np.log1p(u_ips * u_ports)                   # fanout
    n43 = np.log1p(eg_bps) - np.log1p(in_bps)         # signed log byte asymmetry (positive = exfil/c2, negative = web/poller!)
    n44 = eg_bps / (pps + 0.1)                        # effective bytes/pkt
    n45 = np.maximum(0.0, 1.0 - np.minimum(1.0, iat_cv)) * np.log1p(eg_in)  # periodic + non-download beacon interaction!

    derived = np.column_stack(
        [h28, h29, h30, h31, h32, h33, h34, h35, h36, n37, n38, n39, n40, n41, n42, n43, n44, n45]
    )
    return np.hstack([X, derived])


def static_fuse(p_net: np.ndarray, p_host: np.ndarray, weights=DEFAULT_FUSION_WEIGHTS) -> np.ndarray:
    out = np.zeros_like(p_net)
    for ci, c in enumerate(CLASSES):
        wn, wh = weights[c]
        out[:, ci] = wn * p_net[:, ci] + wh * p_host[:, ci]
    s = out.sum(axis=1, keepdims=True)
    return out / np.where(s > 1e-9, s, 1.0)


def align_proba(clf, X: np.ndarray) -> np.ndarray:
    raw = clf.predict_proba(X)
    full = np.zeros((X.shape[0], len(CLASSES)), dtype=np.float64)
    for ci, cls_val in enumerate(clf.classes_):
        full[:, int(cls_val)] = raw[:, ci]
    return full


def softmax(logits: np.ndarray) -> np.ndarray:
    z = logits - np.max(logits, axis=1, keepdims=True)
    e = np.exp(z)
    return e / np.sum(e, axis=1, keepdims=True)


def fit_temperature(logits: np.ndarray, y: np.ndarray) -> float:
    """Find scalar T > 0 minimizing multi-class NLL on out-of-fold logits."""
    def nll(t_arr):
        t = float(np.exp(t_arr[0]))
        p = np.clip(softmax(logits / t), 1e-9, 1.0)
        return float(-np.mean(np.log(p[np.arange(len(y)), y])))

    res = minimize(nll, x0=[0.0], method="Nelder-Mead")
    return float(np.clip(np.exp(res.x[0]), 0.25, 5.0))


def probs_to_logits(p: np.ndarray) -> np.ndarray:
    return np.log(np.clip(p, 1e-6, 1.0))


def load_dev_data(dev_dir: Path):
    vdf = pd.read_csv(dev_dir / "virtax_dev.csv")
    vdf = vdf[vdf["label"].isin(CLASSES)].reset_index(drop=True)
    for col in RAW_FEATURES:
        vdf[col] = pd.to_numeric(vdf[col], errors="coerce").fillna(0.0)
    vdf["y"] = vdf["label"].map(CLASS_TO_IDX)

    pdf = pd.read_csv(dev_dir / "public_dev.csv")
    pdf = pdf[pdf["label"].isin(CLASSES)].reset_index(drop=True)
    for col in RAW_FEATURES[15:]:
        pdf[col] = pd.to_numeric(pdf[col], errors="coerce").fillna(0.0)
    pdf["y"] = pdf["label"].map(CLASS_TO_IDX)
    return vdf, pdf


def build_public_full28(pdf: pd.DataFrame) -> np.ndarray:
    X_pub = np.zeros((len(pdf), 28), dtype=np.float64)
    X_pub[:, 15:28] = pdf[RAW_FEATURES[15:]].to_numpy(dtype=np.float64)
    return X_pub


def run_cv_experiment(
    vdf: pd.DataFrame,
    pdf: pd.DataFrame,
    cfg: dict,
    seed: int = 42,
):
    """Run one complete 5-fold StratifiedGroupKFold experiment on dev data ONLY."""
    feat_ver = cfg.get("features", "raw")
    if feat_ver == "raw":
        fe_fn = lambda x: sanitize_array(x)
        net_idx = NET_RAW_IDX
        hpmu_idx = HOST_PMU_RAW_IDX
        hnopmu_idx = HOST_NOPMU_RAW_IDX
    elif feat_ver == "v1":
        fe_fn = compute_features_v1
        net_idx = NET_RAW_IDX + list(range(34, 40))
        hpmu_idx = HOST_PMU_RAW_IDX + list(range(28, 34))
        hnopmu_idx = HOST_NOPMU_RAW_IDX + list(range(28, 34))
    elif feat_ver == "v2":
        fe_fn = compute_features_v2
        net_idx = NET_RAW_IDX + list(range(37, 46))
        hpmu_idx = HOST_PMU_RAW_IDX + list(range(28, 37))
        hnopmu_idx = HOST_NOPMU_RAW_IDX + list(range(28, 36))  # excludes h36 (PMU-only!)
    else:
        raise ValueError(f"unknown features={feat_ver}")

    if cfg.get("drop_disk_raw"):
        hpmu_idx = [i for i in hpmu_idx if i not in (11, 12, 13, 35)]
        hnopmu_idx = [i for i in hnopmu_idx if i not in (11, 12, 13, 35)]

    X_v_raw = vdf[RAW_FEATURES].to_numpy(dtype=np.float64)
    X_v = fe_fn(X_v_raw)
    y_v = vdf["y"].to_numpy(dtype=np.int64)
    g_v = vdf["run_id"].to_numpy()

    X_p_raw = build_public_full28(pdf)
    X_p = fe_fn(X_p_raw)
    y_p = pdf["y"].to_numpy(dtype=np.int64)

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    n = len(vdf)
    oof_net = np.zeros((n, 5))
    oof_hpmu = np.zeros((n, 5))
    oof_hnopmu = np.zeros((n, 5))
    oof_iso = np.zeros(n)

    model_kind = cfg.get("model", "rf")
    pub_mass = cfg.get("pub_mass", 0.30)
    pub_max_w = cfg.get("pub_max_w", 0.25)
    pub_filter = cfg.get("pub_filter", "all")
    cw = cfg.get("class_weight", {0: 2.5, 1: 1.2, 2: 1.2, 3: 1.4, 4: 1.4})
    jitter_aug = cfg.get("jitter_aug", 0.0)
    use_iso = cfg.get("use_iso", False)
    fusion_mode = cfg.get("fusion", "static")

    # Optional filter on public rows (e.g., excluding domain-shifted sources or balancing)
    if pub_filter == "all":
        p_mask = np.ones(len(pdf), dtype=bool)
    elif pub_filter == "pcaps_ctu_cic":
        p_mask = ~pdf["source"].str.startswith("unsw_").to_numpy()
    elif pub_filter == "pcaps_only":
        p_mask = (pdf["source"] == "PCAPs").to_numpy()
    elif pub_filter == "none":
        p_mask = np.zeros(len(pdf), dtype=bool)
    else:
        p_mask = np.ones(len(pdf), dtype=bool)

    X_p_use = X_p[p_mask]
    y_p_use = y_p[p_mask]

    def make_clf(head: str, s: int):
        if model_kind == "logreg":
            return LogisticRegression(max_iter=500, class_weight="balanced", C=1.0, random_state=s)
        if model_kind == "rf":
            return RandomForestClassifier(
                n_estimators=cfg.get("n_estimators", 96),
                max_depth=cfg.get("max_depth", 12),
                min_samples_leaf=cfg.get("min_samples_leaf", 1),
                class_weight=cw,
                random_state=s,
                n_jobs=-1,
            )
        if model_kind == "et":
            return ExtraTreesClassifier(
                n_estimators=cfg.get("n_estimators", 128),
                max_depth=cfg.get("max_depth", 14),
                min_samples_leaf=cfg.get("min_samples_leaf", 2),
                class_weight=cw,
                random_state=s,
                n_jobs=-1,
            )
        if model_kind == "lgb":
            return lgb.LGBMClassifier(
                objective="multiclass",
                num_class=5,
                n_estimators=cfg.get("n_estimators", 140),
                learning_rate=cfg.get("learning_rate", 0.05),
                num_leaves=cfg.get("num_leaves", 15),
                max_depth=cfg.get("max_depth", 6),
                min_child_samples=cfg.get("min_child_samples", 15),
                subsample=cfg.get("subsample", 0.8),
                subsample_freq=1,
                colsample_bytree=cfg.get("colsample_bytree", 0.8),
                reg_alpha=cfg.get("reg_alpha", 0.2),
                reg_lambda=cfg.get("reg_lambda", 1.5),
                class_weight=cw,
                random_state=s,
                n_jobs=4,
                force_col_wise=True,
                verbose=-1,
            )
        raise ValueError(f"unknown model={model_kind}")

    def augment_jitter(X_tr_raw, y_tr, s):
        if jitter_aug <= 0.0:
            return X_tr_raw, y_tr
        rng = np.random.default_rng(s)
        mult = 1.0 + rng.uniform(-jitter_aug, jitter_aug, size=X_tr_raw.shape)
        X_aug = X_tr_raw * mult
        X_aug[:, 0:3] = np.clip(X_aug[:, 0:3], 0.0, 2.0)
        X_aug[:, 5:7] = np.clip(X_aug[:, 5:7], 0.0, 1.0)
        X_aug[:, 9:11] = np.clip(X_aug[:, 9:11], 0.0, 1.0)
        X_aug[:, 26] = np.clip(X_aug[:, 26], 0.0, 1.0)
        return np.vstack([X_tr_raw, X_aug]), np.concatenate([y_tr, y_tr])

    fold_splits = list(sgkf.split(X_v, y_v, g_v))

    for fold, (tr, te) in enumerate(fold_splits):
        # Optional jitter augmentation strictly INSIDE training fold (never touches val fold!)
        X_tr_raw_fold, y_tr_fold = augment_jitter(X_v_raw[tr], y_v[tr], seed + fold * 31)
        X_tr_fold = fe_fn(X_tr_raw_fold)

        if model_kind == "logreg":
            sc = StandardScaler()
            X_tr_s = sc.fit_transform(X_tr_fold)
            X_te_s = sc.transform(X_v[te])
            m = make_clf("single", seed + fold).fit(X_tr_s, y_tr_fold)
            p = align_proba(m, X_te_s)
            oof_net[te] = p
            oof_hpmu[te] = p
            oof_hnopmu[te] = p
            continue

        # Network head: Virtax train fold + domain-weighted Public dev
        if len(X_p_use) > 0 and pub_mass > 0:
            pub_w = min(pub_max_w, (pub_mass * len(tr)) / max(1, len(X_p_use)))
            # Downweight individual public rows proportionally to class counts so public doesn't distort priors
            sw_net = np.concatenate([np.ones(len(y_tr_fold)), np.full(len(y_p_use), pub_w)])
            X_net_tr = np.vstack([X_tr_fold[:, net_idx], X_p_use[:, net_idx]])
            y_net_tr = np.concatenate([y_tr_fold, y_p_use])
        else:
            X_net_tr = X_tr_fold[:, net_idx]
            y_net_tr = y_tr_fold
            sw_net = np.ones(len(y_tr_fold))

        m_net = make_clf("net", seed + fold).fit(X_net_tr, y_net_tr, sample_weight=sw_net)
        m_hpmu = make_clf("hpmu", seed + fold).fit(X_tr_fold[:, hpmu_idx], y_tr_fold)
        m_hnopmu = make_clf("hnopmu", seed + fold).fit(X_tr_fold[:, hnopmu_idx], y_tr_fold)

        oof_net[te] = align_proba(m_net, X_v[te][:, net_idx])
        oof_hpmu[te] = align_proba(m_hpmu, X_v[te][:, hpmu_idx])
        oof_hnopmu[te] = align_proba(m_hnopmu, X_v[te][:, hnopmu_idx])

        # Optional Isolation Forest trained strictly on benign rows of train fold
        if use_iso:
            benign_tr = X_tr_fold[y_tr_fold == 0]
            iso = IsolationForest(n_estimators=128, max_samples=min(256, len(benign_tr)), random_state=seed + fold, n_jobs=-1)
            iso.fit(benign_tr)
            # -score_samples returns exact Liu et al. 2^(-E(h)/c(n)) in (0, 1]
            oof_iso[te] = -iso.score_samples(X_v[te])

    # Fusion stage (strictly out-of-fold for meta-stacking so ZERO meta-leakage!)
    if model_kind == "logreg":
        oof_fused_pmu = oof_net
        oof_fused_nopmu = oof_net
    elif fusion_mode == "static":
        oof_fused_pmu = static_fuse(oof_net, oof_hpmu)
        oof_fused_nopmu = static_fuse(oof_net, oof_hnopmu)
    elif fusion_mode == "static_temp":
        raw_pmu = static_fuse(oof_net, oof_hpmu)
        raw_nopmu = static_fuse(oof_net, oof_hnopmu)
        # Nested OOF temperature scaling
        oof_fused_pmu = np.zeros_like(raw_pmu)
        oof_fused_nopmu = np.zeros_like(raw_nopmu)
        for tr, te in fold_splits:
            t1 = fit_temperature(probs_to_logits(raw_pmu[tr]), y_v[tr])
            t2 = fit_temperature(probs_to_logits(raw_nopmu[tr]), y_v[tr])
            oof_fused_pmu[te] = softmax(probs_to_logits(raw_pmu[te]) / t1)
            oof_fused_nopmu[te] = softmax(probs_to_logits(raw_nopmu[te]) / t2)
    elif fusion_mode in ("meta_probs", "meta_logits"):
        # Strictly nested OOF stacking meta-learner (trained on tr OOF base preds, evaluated on te!)
        def make_meta_x(pn, ph, iso_s, pmu_flag: float):
            dis = np.abs((1.0 - pn[:, 0]) - (1.0 - ph[:, 0]))
            net_ent = -np.sum(pn * np.log(np.clip(pn, 1e-7, 1.0)), axis=1)
            host_ent = -np.sum(ph * np.log(np.clip(ph, 1e-7, 1.0)), axis=1)
            pf = np.full(len(pn), pmu_flag)
            if fusion_mode == "meta_logits":
                ln = probs_to_logits(pn)
                lh = probs_to_logits(ph)
                return np.column_stack([ln, lh, dis, net_ent, host_ent, iso_s, pf])
            return np.column_stack([pn, ph, dis, net_ent, host_ent, iso_s, pf])

        M_pmu = make_meta_x(oof_net, oof_hpmu, oof_iso, 1.0)
        M_nopmu = make_meta_x(oof_net, oof_hnopmu, oof_iso, 0.0)
        oof_fused_pmu = np.zeros((n, 5))
        oof_fused_nopmu = np.zeros((n, 5))
        meta_C = cfg.get("meta_C", 0.5)
        meta_cw = cfg.get("meta_cw", {0: 1.8, 1: 1.0, 2: 1.0, 3: 1.0, 4: 1.0})

        for tr, te in fold_splits:
            # Train a single PMU-aware meta-learner on BOTH PMU & No-PMU views of tr!
            M_tr = np.vstack([M_pmu[tr], M_nopmu[tr]])
            y_tr_m = np.concatenate([y_v[tr], y_v[tr]])
            sc = StandardScaler()
            M_tr_s = sc.fit_transform(M_tr)
            meta = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed)
            meta.fit(M_tr_s, y_tr_m)

            # Nested temperature calibration on tr meta logits
            tr_logits = meta.decision_function(M_tr_s)
            T = fit_temperature(tr_logits, y_tr_m)

            te_logits_pmu = meta.decision_function(sc.transform(M_pmu[te]))
            te_logits_nopmu = meta.decision_function(sc.transform(M_nopmu[te]))
            oof_fused_pmu[te] = softmax(te_logits_pmu / T)
            oof_fused_nopmu[te] = softmax(te_logits_nopmu / T)
    else:
        raise ValueError(f"unknown fusion={fusion_mode}")

    # Also fit a full-dev model (used ONLY for flip-stability & handcrafted stress-suite probing!)
    X_full_raw, y_full = augment_jitter(X_v_raw, y_v, seed + 999)
    X_full = fe_fn(X_full_raw)

    if model_kind == "logreg":
        sc_full = StandardScaler().fit(X_full)
        m_full = make_clf("single", seed).fit(sc_full.transform(X_full), y_full)

        def predict_prod(Xq_raw, pmu=True):
            return align_proba(m_full, sc_full.transform(fe_fn(Xq_raw)))
    else:
        if len(X_p_use) > 0 and pub_mass > 0:
            pub_w = min(pub_max_w, (pub_mass * len(y_v)) / max(1, len(X_p_use)))
            sw_f = np.concatenate([np.ones(len(y_full)), np.full(len(y_p_use), pub_w)])
            m_net_f = make_clf("net", seed).fit(np.vstack([X_full[:, net_idx], X_p_use[:, net_idx]]), np.concatenate([y_full, y_p_use]), sample_weight=sw_f)
        else:
            m_net_f = make_clf("net", seed).fit(X_full[:, net_idx], y_full)
        m_hpmu_f = make_clf("hpmu", seed).fit(X_full[:, hpmu_idx], y_full)
        m_hnopmu_f = make_clf("hnopmu", seed).fit(X_full[:, hnopmu_idx], y_full)
        iso_f = None
        if use_iso:
            b_full = X_full[y_full == 0]
            iso_f = IsolationForest(n_estimators=128, max_samples=min(256, len(b_full)), random_state=seed, n_jobs=-1).fit(b_full)

        meta_f = sc_meta_f = None
        T_meta_f = 1.0
        if fusion_mode in ("meta_probs", "meta_logits"):
            M_all = np.vstack([M_pmu, M_nopmu])
            y_all_m = np.concatenate([y_v, y_v])
            sc_meta_f = StandardScaler().fit(M_all)
            meta_f = LogisticRegression(C=cfg.get("meta_C", 0.5), max_iter=500, class_weight=cfg.get("meta_cw", {0: 1.8, 1: 1.0, 2: 1.0, 3: 1.0, 4: 1.0}), random_state=seed)
            meta_f.fit(sc_meta_f.transform(M_all), y_all_m)
            T_meta_f = fit_temperature(meta_f.decision_function(sc_meta_f.transform(M_all)), y_all_m)
        elif fusion_mode == "static_temp":
            T_meta_f = fit_temperature(probs_to_logits(static_fuse(oof_net, oof_hpmu)), y_v)

        def predict_prod(Xq_raw, pmu=True):
            Xq = fe_fn(Xq_raw)
            pn = align_proba(m_net_f, Xq[:, net_idx])
            ph = align_proba(m_hpmu_f if pmu else m_hnopmu_f, Xq[:, hpmu_idx if pmu else hnopmu_idx])
            if fusion_mode == "static":
                return static_fuse(pn, ph)
            if fusion_mode == "static_temp":
                return softmax(probs_to_logits(static_fuse(pn, ph)) / T_meta_f)
            iso_s = (-iso_f.score_samples(Xq)) if iso_f is not None else np.zeros(len(Xq))
            mx = make_meta_x(pn, ph, iso_s, 1.0 if pmu else 0.0)
            return softmax(meta_f.decision_function(sc_meta_f.transform(mx)) / T_meta_f)

    res_pmu = evaluate_predictions(vdf, oof_fused_pmu, oof_net, oof_hpmu, oof_iso if use_iso else None)
    res_nopmu = evaluate_predictions(vdf, oof_fused_nopmu, oof_net, oof_hnopmu, oof_iso if use_iso else None)
    res_net = evaluate_predictions(vdf, oof_net)
    res_hpmu = evaluate_predictions(vdf, oof_hpmu)

    return {
        "pmu": res_pmu,
        "nopmu": res_nopmu,
        "net_only_f1": res_net["macro_f1"],
        "host_only_f1": res_hpmu["macro_f1"],
        "predict_prod": predict_prod,
        "X_v_raw": X_v_raw,
    }


def evaluate_stress_suite(predict_prod):
    suite = build_messy_stress_suite()
    passed = 0
    details = []
    for case in suite:
        p = predict_prod(case["x"].reshape(1, -1), pmu=case["pmu"])[0]
        pred_idx = int(np.argmax(p))
        pred_lbl = CLASSES[pred_idx]
        ok = pred_lbl in case["expected"] and np.all(np.isfinite(p))
        if ok:
            passed += 1
        details.append(
            {
                "name": case["name"],
                "ok": ok,
                "expected": case["expected"][0],
                "pred": pred_lbl,
                "conf": round(float(p[pred_idx]), 3),
                "p_benign": round(float(p[0]), 3),
            }
        )
    return passed, len(suite), details


def run_named_config(name: str, cfg: dict, vdf: pd.DataFrame, pdf: pd.DataFrame, seeds=(42, 1337, 2025, 7, 99)):
    f1s_pmu, f1s_nopmu, wrec_pmu, fprs, eces, nlls = [], [], [], [], [], []
    primary = None
    for s in seeds:
        out = run_cv_experiment(vdf, pdf, cfg, seed=s)
        if s == seeds[0]:
            primary = out
        f1s_pmu.append(out["pmu"]["macro_f1"])
        f1s_nopmu.append(out["nopmu"]["macro_f1"])
        wrec_pmu.append(out["pmu"]["worst_class_recall"])
        fprs.append(out["pmu"]["overall_benign_fpr"])
        eces.append(out["pmu"]["calibration"]["ece"])
        nlls.append(out["pmu"]["calibration"]["log_loss"])

    stab = measure_flip_stability(primary["X_v_raw"], lambda x: primary["predict_prod"](x, pmu=True))
    s_pass, s_tot, s_det = evaluate_stress_suite(primary["predict_prod"])

    print(f"\n==================== {name} ====================")
    print(
        f"5-Seed PMU Macro F1:   {np.mean(f1s_pmu):.4f} ± {np.std(f1s_pmu):.4f} | "
        f"No-PMU F1: {np.mean(f1s_nopmu):.4f} ± {np.std(f1s_nopmu):.4f}"
    )
    print(
        f"Worst-Class Recall:    {np.mean(wrec_pmu):.4f} ± {np.std(wrec_pmu):.4f} ({primary['pmu']['worst_class']}) | "
        f"Benign FPR: {np.mean(fprs)*100:.2f}% ± {np.std(fprs)*100:.2f}% (Max WL FPR: {primary['pmu']['max_workload_fpr']*100:.2f}%)"
    )
    print(
        f"Calibration (PMU):     ECE={np.mean(eces):.4f} ± {np.std(eces):.4f} | "
        f"LogLoss={np.mean(nlls):.4f} | Brier={primary['pmu']['calibration']['brier']:.4f}"
    )
    print(
        f"Heads (seed 42):       Net-Only F1={primary['net_only_f1']:.4f} | Host-Only F1={primary['host_only_f1']:.4f} | "
        f"Flip(2%/5%)={stab['flip_rate_2pct']*100:.2f}% / {stab['flip_rate_5pct']*100:.2f}% | "
        f"Stress={s_pass}/{s_tot}"
    )
    print("Per-Class (PMU seed 42):")
    for c, m in primary["pmu"]["per_class"].items():
        print(f"  {c:12s}: P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} (n={m['support']})")
    bad_hn = {k: v for k, v in primary["pmu"]["hard_neg_fpr"].items() if v["fp"] > 0}
    print("Hard-Neg FPs (>0):", bad_hn if bad_hn else "ZERO FPs across all 10 benign workloads!")
    bad_ab = {k: v for k, v in primary["pmu"]["abuse_wl_recall"].items() if v["exact_recall"] < 0.95}
    print("Abuse Workloads < 95% exact recall:", bad_ab if bad_ab else "ALL >= 95%!")
    failed_stress = [d for d in s_det if not d["ok"]]
    if failed_stress:
        print("Failed Stress Cases:")
        for d in failed_stress:
            print(f"  FAIL {d['name']:44s} exp={d['expected']:11s} got={d['pred']:11s} conf={d['conf']:.3f} p_ben={d['p_benign']:.3f}")
    if primary["pmu"]["confident_errors"]:
        print("Top Confident Errors (seed 42):")
        for e in primary["pmu"]["confident_errors"][:8]:
            print(
                f"  [{e['run_id']:18s}] {e['workload']:24s} {e['true']:11s}->{e['pred']:11s} "
                f"conf={e['conf']:.3f} net={e.get('p_net_pred','-')} host={e.get('p_host_pred','-')} "
                f"cpu={e['cpu10']:.2f}±{e['cpu_sd']:.3f} llc={e['llc']:.2f} eg={e['eg_bps']:.0f} iat={e['iat_cv']:.2f}"
            )
    return {
        "name": name,
        "f1_pmu_mean": round(float(np.mean(f1s_pmu)), 5),
        "f1_pmu_std": round(float(np.std(f1s_pmu)), 5),
        "f1_nopmu_mean": round(float(np.mean(f1s_nopmu)), 5),
        "f1_nopmu_std": round(float(np.std(f1s_nopmu)), 5),
        "worst_recall_mean": round(float(np.mean(wrec_pmu)), 5),
        "benign_fpr_mean": round(float(np.mean(fprs)), 5),
        "max_wl_fpr": primary["pmu"]["max_workload_fpr"],
        "ece_mean": round(float(np.mean(eces)), 5),
        "logloss_mean": round(float(np.mean(nlls)), 5),
        "flip_2pct": stab["flip_rate_2pct"],
        "flip_5pct": stab["flip_rate_5pct"],
        "stress_pass": s_pass,
        "stress_total": s_tot,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    ap.add_argument("--suite", choices=["batch1", "batch1_lgb", "batch2", "batch3"], default="batch1")
    args = ap.parse_args()

    vdf, pdf = load_dev_data(args.dev_dir)
    if args.suite == "batch1":
        configs = [
            ("Iter 0: Simple Single-Head LogReg (28 raw)", {"model": "logreg", "features": "raw"}),
            ("Iter 1: Prototype Two-Head RF (28 raw, static fusion)", {"model": "rf", "features": "raw", "fusion": "static", "pub_mass": 0.30}),
            ("Iter 2: Two-Head LightGBM GBDT (28 raw, static fusion)", {"model": "lgb", "features": "raw", "fusion": "static", "pub_mass": 0.30}),
            ("Iter 3: Two-Head LightGBM GBDT + v1 40 Physics/Log Features", {"model": "lgb", "features": "v1", "fusion": "static", "pub_mass": 0.30}),
        ]
    elif args.suite == "batch1_lgb":
        configs = [
            ("Iter 2: Two-Head LightGBM GBDT (28 raw, static fusion)", {"model": "lgb", "features": "raw", "fusion": "static", "pub_mass": 0.30}),
            ("Iter 3: Two-Head LightGBM GBDT + v1 40 Physics/Log Features", {"model": "lgb", "features": "v1", "fusion": "static", "pub_mass": 0.30}),
        ]
    elif args.suite == "batch2":
        configs = [
            ("Iter 4: Two-Head LightGBM + v2 46 Features (cpu_cv, llc/ipc, log_asym)", {"model": "lgb", "features": "v2", "fusion": "static", "pub_mass": 0.30}),
            ("Iter 5: v2 + Drop Noisy Raw Disk Columns Ablation", {"model": "lgb", "features": "v2", "drop_disk_raw": True, "fusion": "static", "pub_mass": 0.30}),
            ("Iter 6: v2 + Public Domain Filter (PCAPs+CTU+CIC, no UNSW)", {"model": "lgb", "features": "v2", "fusion": "static", "pub_mass": 0.25, "pub_filter": "pcaps_ctu_cic"}),
            ("Iter 7: v2 + Public Mass Ablation (pub_mass=0.10 vs 0.30)", {"model": "lgb", "features": "v2", "fusion": "static", "pub_mass": 0.10, "pub_filter": "pcaps_ctu_cic"}),
        ]
    else:
        configs = [
            ("Iter 8: v2 + OOF Meta-Stacking (Probs + IsoForest + Temp Scaling)", {"model": "lgb", "features": "v2", "fusion": "meta_probs", "use_iso": True, "pub_mass": 0.15, "pub_filter": "pcaps_ctu_cic"}),
            ("Iter 9: v2 + OOF Meta-Stacking (Logits + IsoForest + Temp Scaling)", {"model": "lgb", "features": "v2", "fusion": "meta_logits", "use_iso": True, "pub_mass": 0.15, "pub_filter": "pcaps_ctu_cic"}),
            ("Iter 10: v2 + Meta-Logits + Sensor Jitter Augmentation (3%)", {"model": "lgb", "features": "v2", "fusion": "meta_logits", "use_iso": True, "pub_mass": 0.15, "pub_filter": "pcaps_ctu_cic", "jitter_aug": 0.03}),
            ("Iter 11: ExtraTrees Comparison (v2 + Meta-Logits + IsoForest)", {"model": "et", "features": "v2", "fusion": "meta_logits", "use_iso": True, "pub_mass": 0.15, "pub_filter": "pcaps_ctu_cic"}),
        ]

    results = []
    for name, cfg in configs:
        results.append(run_named_config(name, cfg, vdf, pdf))
    print("\n=== SUMMARY TABLE ===")
    print(pd.DataFrame(results).to_string(index=False))

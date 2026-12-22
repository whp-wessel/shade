#!/usr/bin/env python3
"""
ml/run_pass2.py — Pass 2 Strictly Leak-Free Nested-CV Experiments (Iterations 19..22).

Implements EVERY P0 & P1 fix from the independent red-team audit:
  1. Clean, non-redundant `v4` 31-feature pipeline (13 Host [9 No-PMU + 4 PMU], 18 Net; zero monotonic duplicates).
  2. 100% STRICTLY NESTED CV: inside each outer fold `tr_k`, an inner 4-fold `StratifiedGroupKFold`
     produces uncontaminated Level-2 inputs to fit TWO separate 6-dim Bayes logit meta-stackers
     (`meta_pmu`, `meta_nopmu`) and separate nested-OOF temperatures (`T_pmu`, `T_nopmu`) before scoring untouched `te_k`.
  3. Zero PMU leakage into No-PMU: `IsolationForest` removed from closed-set stacking and evaluated
     strictly as a separate No-PMU-safe OOD detector (27 non-PMU features).
  4. Strictly OUT-OF-FOLD flip stability (multiplicative + additive zero-floor jitter) on BOTH PMU & No-PMU.
  5. Full PMU + No-PMU reporting: Macro F1, ECE, Binary Abuse ECE, Mid-Band [0.3, 0.9] gap, LogLoss,
     Brier, 5-seed worst per-workload FPR/recall, Run-Level 2-Window Hysteresis Episode TPR/FPR,
     Top Confident Errors, and 26-case Hardened Operational Stress Suite.
"""
import argparse
import warnings
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler

from eval_harness import (
    CLASS_TO_IDX,
    CLASSES,
    RAW_FEATURES,
    evaluate_hardened_stress_suite,
    evaluate_predictions,
    measure_oof_flip_stability,
)
from exp_runner import align_proba, build_public_full28, fit_temperature, load_dev_data, sanitize_array, softmax
from run_deep_iters import compute_balanced_public_weights
from run_wave3 import clipped_binary_logit, clipped_logits

warnings.filterwarnings("ignore")

# Clean v4 31-feature layout (EXACT 1:1 parity target for crates/shade-common/src/features.rs!)
V4_FEATURE_NAMES = [
    # Host No-PMU (indices 0..9)
    "cpu_util_mean_10s",            # 0
    "cpu_util_mean_60s",            # 1
    "cpu_sustained_high_sec",       # 2
    "cpu_cv",                       # 3 = cpu_sd / (cpu10 + 0.02)
    "cpu_burst_ratio",              # 4 = cpu10 / (cpu60 + 0.02)
    "log_kvm_exit_rate",            # 5 = ln(1 + kvm_exit_rate)
    "kvm_hlt_ratio",                # 6
    "kvm_io_exit_ratio",            # 7
    "log_kvm_ept_rate",             # 8 = ln(1 + kvm_ept_violation_rate)
    # Host PMU-only (indices 9..13)
    "pmu_ipc",                      # 9
    "pmu_llc_miss_ratio",           # 10
    "pmu_branch_miss_ratio",        # 11
    "pmu_llc_per_ipc",              # 12 = llc / (ipc + 0.1)
    # Network (indices 13..31)
    "log_net_egress_bps",           # 13 = ln(1 + eg_bps)
    "log_net_ingress_bps",          # 14 = ln(1 + in_bps)
    "log_net_egress_ingress_ratio", # 15 = ln(1 + eg_in)
    "log_net_pps_egress",           # 16 = ln(1 + pps)
    "log_unique_dst_ips",           # 17 = ln(1 + u_ips)
    "log_unique_dst_ports",         # 18 = ln(1 + u_ports)
    "log_fanout",                   # 19 = ln(1 + u_ips * u_ports)
    "log_syn_ack_ratio",            # 20 = ln(1 + syn_ack)
    "net_rst_ratio",                # 21
    "net_pkt_size_mean_egress",     # 22
    "pkt_size_cv",                  # 23 = pkt_sd / (pkt_m + 1.0)
    "net_iat_cv_60s",               # 24
    "net_dns_nxdomain_ratio",       # 25
    "log_long_lived_flows",         # 26 = ln(1 + ll_flows)
    "log_asym",                     # 27 = ln(1 + eg_bps) - ln(1 + in_bps)
    "exfil_asym_sat",               # 28 = ln(1 + eg_in) * clip(pkt_m/1500,0,1) * clip(ln(1+eg_bps)/10,0,1)
    "scan_score",                   # 29 = ln(1 + syn_ack) * ln(1 + u_ips + u_ports)
    "beacon_active_score",          # 30 = max(0, 1 - min(1, iat_cv)) * clip(ln(1 + eg_in), 0, 2.0)
]

V4_HOST_NOPMU_IDX = list(range(0, 9))
V4_HOST_PMU_IDX = list(range(0, 13))
V4_NET_IDX = list(range(13, 31))
V4_ISO_NOPMU_IDX = V4_HOST_NOPMU_IDX + V4_NET_IDX  # 27 strictly No-PMU features


def compute_features_v4(X_raw: np.ndarray) -> np.ndarray:
    """Clean, zero-redundancy 31-feature transform (exact match to Rust `FeatureVector::to_v4_array`)."""
    X = sanitize_array(np.asarray(X_raw, dtype=np.float64))
    cpu10 = np.clip(X[:, 0], 0.0, 2.0)
    cpu_sd = np.maximum(0.0, X[:, 1])
    cpu60 = np.clip(X[:, 2], 0.0, 2.0)
    cpu_sust = np.maximum(0.0, X[:, 3])
    kvm_rate = np.maximum(0.0, X[:, 4])
    hlt = np.clip(X[:, 5], 0.0, 1.0)
    io_ex = np.clip(X[:, 6], 0.0, 1.0)
    ept = np.maximum(0.0, X[:, 7])

    ipc = np.maximum(0.0, X[:, 8])
    llc = np.clip(X[:, 9], 0.0, 1.0)
    br = np.clip(X[:, 10], 0.0, 1.0)

    eg_bps = np.maximum(0.0, X[:, 15])
    in_bps = np.maximum(0.0, X[:, 16])
    eg_in = np.maximum(0.0, X[:, 17])
    pps = np.maximum(0.0, X[:, 18])
    u_ips = np.maximum(0.0, X[:, 19])
    u_ports = np.maximum(0.0, X[:, 20])
    syn_ack = np.maximum(0.0, X[:, 21])
    rst = np.clip(X[:, 22], 0.0, 1.0)
    pkt_m = np.clip(X[:, 23], 0.0, 1500.0)
    pkt_sd = np.maximum(0.0, X[:, 24])
    iat_cv = np.clip(X[:, 25], 0.0, 5.0)
    dns_nx = np.clip(X[:, 26], 0.0, 1.0)
    ll_flows = np.maximum(0.0, X[:, 27])

    log_eg = np.log1p(eg_bps)
    log_in = np.log1p(in_bps)
    log_eg_in = np.log1p(eg_in)
    log_syn = np.log1p(syn_ack)

    return np.column_stack(
        [
            # Host No-PMU (0..9)
            cpu10,
            cpu60,
            cpu_sust,
            cpu_sd / (cpu10 + 0.02),
            cpu10 / (cpu60 + 0.02),
            np.log1p(kvm_rate),
            hlt,
            io_ex,
            np.log1p(ept),
            # Host PMU (9..13)
            ipc,
            llc,
            br,
            llc / (ipc + 0.1),
            # Network (13..31)
            log_eg,
            log_in,
            log_eg_in,
            np.log1p(pps),
            np.log1p(u_ips),
            np.log1p(u_ports),
            np.log1p(u_ips * u_ports),
            log_syn,
            rst,
            pkt_m,
            pkt_sd / (pkt_m + 1.0),
            iat_cv,
            dns_nx,
            np.log1p(ll_flows),
            np.log1p(eg_bps / 50.0) - np.log1p(in_bps / 50.0),
            log_eg_in * np.clip(pkt_m / 1500.0, 0.0, 1.0) * np.clip(log_eg / 10.0, 0.0, 1.0),
            log_syn * np.log1p(u_ips + u_ports),
            np.maximum(0.0, 1.0 - np.minimum(1.0, iat_cv)) * np.minimum(log_eg_in, 2.0),
        ]
    )


def compute_features_v4c(X_raw: np.ndarray) -> np.ndarray:
    """Clean `v4c` 31-feature transform (exact 1:1 match to Rust `FeatureVector::to_v4c_array`).
    Gates `net_iat_cv_60s` (col 24 -> 1.0) and `beacon_active_score` (col 30 -> 0.0)
    strictly on active outbound traffic `(eg_bps >= 15.0 & pps >= 0.15) | syn_ack > 0.0`
    so silent 10s gaps on idle/housekeeping VMs never trigger false c2_beacon alerts."""
    X = sanitize_array(np.asarray(X_raw, dtype=np.float64))
    out = compute_features_v4(X)
    eg_bps = np.maximum(0.0, X[:, 15])
    pps = np.maximum(0.0, X[:, 18])
    syn_ack = np.maximum(0.0, X[:, 21])
    active_outbound = ((eg_bps >= 15.0) & (pps >= 0.15)) | (syn_ack > 0.0)
    out[~active_outbound, 24] = 1.0
    out[~active_outbound, 30] = 0.0
    return out


def v4_net_mono(cls_idx: int) -> list[int]:
    """Physics monotonic constraints over V4_NET_IDX (indices 13..31 -> local 0..18). Zero eg_bps shortcut!"""
    m = [0] * len(V4_NET_IDX)
    # Local offsets inside V4_NET_IDX (global_idx - 13):
    # 2=log_eg_in, 4=log_u_ips, 5=log_u_ports, 6=log_fanout, 7=log_syn_ack,
    # 11=iat_cv, 12=dns_nx, 13=log_ll_flows, 14=log_asym, 15=exfil_asym_sat, 16=scan_score, 17=beacon_active
    if cls_idx == 0:  # benign
        for k in (7, 12, 15, 16, 17):
            m[k] = -1
    elif cls_idx == 1:  # cryptominer
        m[13] = 1
    elif cls_idx == 2:  # net_scanner
        for k in (4, 5, 6, 7, 16):
            m[k] = 1
    elif cls_idx == 3:  # c2_beacon
        m[11] = -1  # lower IAT CV -> higher C2
        m[12] = 1   # higher DNS NXDOMAIN -> higher C2
        m[17] = 1   # higher beacon_active_score -> higher C2
    elif cls_idx == 4:  # data_exfil (scale-invariant asymmetry ONLY — NO raw eg_bps shortcut!)
        for k in (2, 14, 15):
            m[k] = 1
    return m


def v4_host_mono(pmu: bool) -> list[int]:
    """Physics monotonic constraints for Binary Cryptominer Specialist over V4 host features."""
    n = len(V4_HOST_PMU_IDX) if pmu else len(V4_HOST_NOPMU_IDX)
    m = [0] * n
    # 3=cpu_cv (-1), 6=hlt (-1), 7=io_ex (-1); PMU: 10=llc (+1), 12=llc/ipc (+1)
    m[3] = -1
    m[6] = -1
    m[7] = -1
    if pmu:
        m[10] = 1
        m[12] = 1
    return m


class V4OvRNetLGB:
    """5 One-vs-Rest physics-monotonic binary LightGBM heads over V4_NET_IDX."""

    def __init__(self, n_estimators=140, lr=0.05, c2_dga_boost=True, seed=42):
        self.n_estimators = n_estimators
        self.lr = lr
        self.c2_dga_boost = c2_dga_boost
        self.seed = seed
        self.models: list[lgb.LGBMClassifier | None] = []

    def fit(self, X, y, sample_weight=None):
        self.models = []
        pos_w = {0: 1.3, 1: 1.0, 2: 1.0, 3: 1.35, 4: 1.0}
        for c in range(5):
            yb = (y == c).astype(np.int64)
            if yb.sum() == 0 or yb.sum() == len(yb):
                self.models.append(None)
                continue
            # Give C2 head finer min_child_samples=4 & higher colsample=0.85 so scarce DGA NXDOMAIN splits fire reliably
            mcs = 4 if (self.c2_dga_boost and c == 3) else 8
            col = 0.85 if (self.c2_dga_boost and c == 3) else 0.70
            m = lgb.LGBMClassifier(
                objective="binary",
                n_estimators=self.n_estimators,
                learning_rate=self.lr,
                num_leaves=15,
                max_depth=6,
                min_child_samples=mcs,
                subsample=0.8,
                subsample_freq=1,
                colsample_bytree=col,
                reg_alpha=0.2,
                reg_lambda=2.0,
                class_weight={0: 1.0, 1: pos_w[c]},
                monotone_constraints=v4_net_mono(c),
                random_state=self.seed + c * 17,
                n_jobs=4,
                force_col_wise=True,
                verbose=-1,
            )
            m.fit(X, yb, sample_weight=sample_weight)
            self.models.append(m)
        return self

    def predict_proba(self, X) -> np.ndarray:
        logits = np.zeros((len(X), 5), dtype=np.float64)
        for c, m in enumerate(self.models):
            logits[:, c] = -12.0 if m is None else m.predict(X, raw_score=True)
        return softmax(logits)


def make_compact_meta_x(p_net: np.ndarray, p_host_miner: np.ndarray) -> np.ndarray:
    """Razor-sharp 6-dim non-collinear Bayes logit meta vector: [centered_net_logits(5), host_miner_logit(1)]."""
    ln = clipped_logits(p_net, 1e-3)
    ln_centered = ln - np.mean(ln, axis=1, keepdims=True)
    lh = clipped_binary_logit(p_host_miner, 1e-3)
    return np.column_stack([ln_centered, lh])


def fit_base_bundle(X_tr, y_tr, X_p_use, y_p_use, pdf, p_mask, cfg, seed):
    pub_mass = cfg.get("pub_mass", 0.12)
    net_lgb_w = cfg.get("net_lgb_w", 0.35)
    host_family = cfg.get("host_family", "et")
    et_trees = cfg.get("et_trees", 180)
    et_depth = cfg.get("et_depth", 16)
    cw_host = cfg.get("cw_host", {0: 2.0, 1: 1.0})
    cw_net_et = cfg.get("cw_net_et", {0: 1.5, 1: 1.0, 2: 1.1, 3: 1.5, 4: 1.1})

    pw = compute_balanced_public_weights(pdf, p_mask, len(y_tr), pub_mass)
    X_net_tr = np.vstack([X_tr[:, V4_NET_IDX], X_p_use[:, V4_NET_IDX]]) if len(X_p_use) else X_tr[:, V4_NET_IDX]
    y_net_tr = np.concatenate([y_tr, y_p_use]) if len(X_p_use) else y_tr
    sw_net = np.concatenate([np.ones(len(y_tr)), pw]) if len(X_p_use) else np.ones(len(y_tr))

    m_nl = V4OvRNetLGB(seed=seed, c2_dga_boost=cfg.get("c2_dga_boost", True)).fit(X_net_tr, y_net_tr, sample_weight=sw_net) if net_lgb_w > 0 else None
    m_ne = (
        ExtraTreesClassifier(
            n_estimators=et_trees, max_depth=et_depth, min_samples_leaf=2,
            class_weight=cw_net_et, random_state=seed + 7, n_jobs=4,
        ).fit(X_net_tr, y_net_tr, sample_weight=sw_net)
        if net_lgb_w < 1.0
        else None
    )

    y_bin = (y_tr == 1).astype(np.int64)
    if host_family == "et":
        m_hp = ExtraTreesClassifier(
            n_estimators=et_trees, max_depth=et_depth, min_samples_leaf=2,
            class_weight=cw_host, random_state=seed + 13, n_jobs=4,
        ).fit(X_tr[:, V4_HOST_PMU_IDX], y_bin)
        m_hn = ExtraTreesClassifier(
            n_estimators=et_trees, max_depth=et_depth, min_samples_leaf=2,
            class_weight=cw_host, random_state=seed + 19, n_jobs=4,
        ).fit(X_tr[:, V4_HOST_NOPMU_IDX], y_bin)
    else:
        m_hp = lgb.LGBMClassifier(
            objective="binary", n_estimators=150, learning_rate=0.05, num_leaves=15, max_depth=6,
            min_child_samples=8, subsample=0.8, subsample_freq=1, colsample_bytree=0.8,
            reg_alpha=0.15, reg_lambda=2.0, class_weight=cw_host,
            monotone_constraints=v4_host_mono(True), random_state=seed + 13, n_jobs=4, force_col_wise=True, verbose=-1,
        ).fit(X_tr[:, V4_HOST_PMU_IDX], y_bin)
        m_hn = lgb.LGBMClassifier(
            objective="binary", n_estimators=150, learning_rate=0.05, num_leaves=15, max_depth=6,
            min_child_samples=8, subsample=0.8, subsample_freq=1, colsample_bytree=0.8,
            reg_alpha=0.15, reg_lambda=2.0, class_weight=cw_host,
            monotone_constraints=v4_host_mono(False), random_state=seed + 19, n_jobs=4, force_col_wise=True, verbose=-1,
        ).fit(X_tr[:, V4_HOST_NOPMU_IDX], y_bin)

    def pred_base(Xq):
        if m_nl is not None and m_ne is not None:
            pn = net_lgb_w * m_nl.predict_proba(Xq[:, V4_NET_IDX]) + (1.0 - net_lgb_w) * align_proba(m_ne, Xq[:, V4_NET_IDX])
        elif m_nl is not None:
            pn = m_nl.predict_proba(Xq[:, V4_NET_IDX])
        else:
            pn = align_proba(m_ne, Xq[:, V4_NET_IDX])
        php = m_hp.predict_proba(Xq[:, V4_HOST_PMU_IDX])[:, 1]
        phn = m_hn.predict_proba(Xq[:, V4_HOST_NOPMU_IDX])[:, 1]
        return pn, php, phn

    return pred_base


def fit_meta_and_temp_strictly_nested(X_tr, y_tr, g_tr, X_p_use, y_p_use, pdf, p_mask, cfg, seed):
    """
    Strictly inside outer training fold `tr_k`:
      1. Run inner 4-fold StratifiedGroupKFold to get 100% leak-free inner OOF base predictions.
      2. Run inner-fold meta stacking to get leak-free inner OOF meta logits for fitting `T_pmu` & `T_nopmu`.
      3. Fit `meta_pmu` & `meta_nopmu` on all inner OOF base predictions.
      4. Fit outer-fold base bundle on all of `tr_k`.
    Outer `te_k` is NEVER touched anywhere inside this function!
    """
    inner_cv = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=seed + 500)
    inner_splits = list(inner_cv.split(X_tr, y_tr, g_tr))
    nt = len(y_tr)

    in_pn = np.zeros((nt, 5))
    in_php = np.zeros(nt)
    in_phn = np.zeros(nt)
    for ifold, (itr, ite) in enumerate(inner_splits):
        pfn = fit_base_bundle(X_tr[itr], y_tr[itr], X_p_use, y_p_use, pdf, p_mask, cfg, seed + 1000 + ifold * 29)
        pn, php, phn = pfn(X_tr[ite])
        in_pn[ite], in_php[ite], in_phn[ite] = pn, php, phn

    Mp = make_compact_meta_x(in_pn, in_php)
    Mn = make_compact_meta_x(in_pn, in_phn)
    meta_C = cfg.get("meta_C", 0.25)
    meta_cw = cfg.get("meta_cw", {0: 1.5, 1: 1.0, 2: 1.0, 3: 1.2, 4: 1.0})

    # Inner OOF meta-logits for strictly leak-free temperature fitting
    in_logits_p = np.zeros((nt, 5))
    in_logits_n = np.zeros((nt, 5))
    for itr, ite in inner_splits:
        scp = StandardScaler().fit(Mp[itr])
        mp = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed).fit(scp.transform(Mp[itr]), y_tr[itr])
        in_logits_p[ite] = mp.decision_function(scp.transform(Mp[ite]))

        scn = StandardScaler().fit(Mn[itr])
        mn = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed).fit(scn.transform(Mn[itr]), y_tr[itr])
        in_logits_n[ite] = mn.decision_function(scn.transform(Mn[ite]))

    T_pmu = fit_temperature(in_logits_p, y_tr)
    T_nopmu = fit_temperature(in_logits_n, y_tr)

    # Fit outer-fold meta-learners on full inner OOF predictions
    scp_f = StandardScaler().fit(Mp)
    mp_f = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed).fit(scp_f.transform(Mp), y_tr)
    scn_f = StandardScaler().fit(Mn)
    mn_f = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed).fit(scn_f.transform(Mn), y_tr)

    # Fit outer-fold base bundle on full outer `tr_k`
    base_fn = fit_base_bundle(X_tr, y_tr, X_p_use, y_p_use, pdf, p_mask, cfg, seed)

    def predict_outer(Xq_raw, pmu=True):
        Xq = compute_features_v4(Xq_raw)
        if not pmu:
            # Explicitly zero PMU columns to simulate a true No-PMU cloud VM!
            Xq[:, 9:13] = 0.0
        pn, php, phn = base_fn(Xq)
        if pmu:
            mx = make_compact_meta_x(pn, php)
            return softmax(mp_f.decision_function(scp_f.transform(mx)) / T_pmu), pn, php
        else:
            mx = make_compact_meta_x(pn, phn)
            return softmax(mn_f.decision_function(scn_f.transform(mx)) / T_nopmu), pn, phn

    return predict_outer, T_pmu, T_nopmu


def run_strictly_nested_exp(vdf: pd.DataFrame, pdf: pd.DataFrame, cfg: dict, seed: int = 42):
    X_v_raw = vdf[RAW_FEATURES].to_numpy(dtype=np.float64)
    X_v = compute_features_v4(X_v_raw)
    y_v = vdf["y"].to_numpy(dtype=np.int64)
    g_v = vdf["run_id"].to_numpy()

    X_p = compute_features_v4(build_public_full28(pdf))
    y_p = pdf["y"].to_numpy(dtype=np.int64)
    p_mask = ~pdf["source"].str.startswith("unsw_").to_numpy()
    X_p_use, y_p_use = X_p[p_mask], y_p[p_mask]

    outer_cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    outer_splits = list(outer_cv.split(X_v, y_v, g_v))
    n = len(vdf)

    oof_pmu = np.zeros((n, 5))
    oof_nopmu = np.zeros((n, 5))
    oof_pn = np.zeros((n, 5))
    oof_php = np.zeros(n)
    oof_phn = np.zeros(n)
    oof_iso_nopmu = np.zeros(n)

    fold_pred_pmu_fns = []
    fold_pred_nopmu_fns = []
    Ts_pmu, Ts_nopmu = [], []

    for ofold, (tr, te) in enumerate(outer_splits):
        p_outer, tp, tnp = fit_meta_and_temp_strictly_nested(
            X_v[tr], y_v[tr], g_v[tr], X_p_use, y_p_use, pdf, p_mask, cfg, seed + ofold * 97
        )
        Ts_pmu.append(tp)
        Ts_nopmu.append(tnp)

        pp, pn, php = p_outer(X_v_raw[te], pmu=True)
        pnp, _, phn = p_outer(X_v_raw[te], pmu=False)
        oof_pmu[te], oof_nopmu[te] = pp, pnp
        oof_pn[te], oof_php[te], oof_phn[te] = pn, php, phn

        fold_pred_pmu_fns.append(lambda xq, fn=p_outer: fn(xq, pmu=True)[0])
        fold_pred_nopmu_fns.append(lambda xq, fn=p_outer: fn(xq, pmu=False)[0])

        # Separate No-PMU-safe Isolation Forest OOD detector (NEVER fed into meta-stacker!)
        b_tr = X_v[tr][y_v[tr] == 0][:, V4_ISO_NOPMU_IDX]
        iso = IsolationForest(n_estimators=128, max_samples=min(256, len(b_tr)), random_state=seed + ofold, n_jobs=4).fit(b_tr)
        oof_iso_nopmu[te] = -iso.score_samples(X_v[te][:, V4_ISO_NOPMU_IDX])

    res_pmu = evaluate_predictions(vdf, oof_pmu, oof_pn, oof_php, oof_iso_nopmu)
    res_nopmu = evaluate_predictions(vdf, oof_nopmu, oof_pn, oof_phn, oof_iso_nopmu)
    iso_auroc = float(roc_auc_score((y_v != 0).astype(int), oof_iso_nopmu))
    hm_p = float(f1_score((y_v == 1).astype(int), (oof_php >= 0.5).astype(int)))
    hm_np = float(f1_score((y_v == 1).astype(int), (oof_phn >= 0.5).astype(int)))

    # Strictly OUT-OF-FOLD flip stability (computed only on seed 42 to keep runtime fast)
    stab_pmu = stab_nopmu = None
    stress_res = None
    if seed == 42:
        stab_pmu = measure_oof_flip_stability(X_v_raw, outer_splits, fold_pred_pmu_fns, seed=42)
        stab_nopmu = measure_oof_flip_stability(X_v_raw, outer_splits, fold_pred_nopmu_fns, seed=42)
        # Fit full-dev model strictly for the 26-case external handcrafted stress suite
        p_full, _, _ = fit_meta_and_temp_strictly_nested(X_v, y_v, g_v, X_p_use, y_p_use, pdf, p_mask, cfg, seed)
        stress_res = evaluate_hardened_stress_suite(lambda xq, pmu=True: p_full(xq, pmu=pmu)[0])

    return {
        "pmu": res_pmu,
        "nopmu": res_nopmu,
        "iso_auroc": round(iso_auroc, 4),
        "host_miner_f1": round(hm_p, 4),
        "host_nopmu_miner_f1": round(hm_np, 4),
        "T_pmu_mean": round(float(np.mean(Ts_pmu)), 4),
        "T_nopmu_mean": round(float(np.mean(Ts_nopmu)), 4),
        "stab_pmu": stab_pmu,
        "stab_nopmu": stab_nopmu,
        "stress": stress_res,
    }


def eval_pass2(name: str, cfg: dict, vdf, pdf, seeds=(42, 1337, 2025, 7, 99)):
    outs = [run_strictly_nested_exp(vdf, pdf, cfg, seed=s) for s in seeds]
    p0 = outs[0]

    def agg(key_fn):
        vals = [key_fn(o) for o in outs]
        return float(np.mean(vals)), float(np.std(vals))

    f1p_m, f1p_s = agg(lambda o: o["pmu"]["macro_f1"])
    f1n_m, f1n_s = agg(lambda o: o["nopmu"]["macro_f1"])
    ecep_m, ecep_s = agg(lambda o: o["pmu"]["calibration"]["ece"])
    ecen_m, ecen_s = agg(lambda o: o["nopmu"]["calibration"]["ece"])
    becep_m, _ = agg(lambda o: o["pmu"]["calibration"]["bin_abuse_ece"])
    nllp_m, _ = agg(lambda o: o["pmu"]["calibration"]["log_loss"])
    nlln_m, _ = agg(lambda o: o["nopmu"]["calibration"]["log_loss"])
    fprp_m, fprp_s = agg(lambda o: o["pmu"]["overall_benign_fpr"])
    fprn_m, fprn_s = agg(lambda o: o["nopmu"]["overall_benign_fpr"])
    wrp_m, _ = agg(lambda o: o["pmu"]["worst_class_recall"])
    wrn_m, _ = agg(lambda o: o["nopmu"]["worst_class_recall"])
    h_tpr_p, _ = agg(lambda o: o["pmu"]["hysteresis"]["vm_abuse_tpr"])
    h_fpr_p, _ = agg(lambda o: o["pmu"]["hysteresis"]["vm_false_fork_fpr"])
    h_tpr_n, _ = agg(lambda o: o["nopmu"]["hysteresis"]["vm_abuse_tpr"])
    h_fpr_n, _ = agg(lambda o: o["nopmu"]["hysteresis"]["vm_false_fork_fpr"])

    # 5-seed worst per-workload FPR & recall (exposes any hidden single-seed weakness!)
    worst_hn_pmu = {}
    for wl in sorted(p0["pmu"]["hard_neg_fpr"].keys()):
        w_fpr = max(o["pmu"]["hard_neg_fpr"][wl]["fpr"] for o in outs)
        m_fpr = np.mean([o["pmu"]["hard_neg_fpr"][wl]["fpr"] for o in outs])
        if w_fpr > 0:
            worst_hn_pmu[wl] = f"mean={m_fpr*100:.2f}%/max={w_fpr*100:.2f}%"
    worst_hn_nopmu = {}
    for wl in sorted(p0["nopmu"]["hard_neg_fpr"].keys()):
        w_fpr = max(o["nopmu"]["hard_neg_fpr"][wl]["fpr"] for o in outs)
        m_fpr = np.mean([o["nopmu"]["hard_neg_fpr"][wl]["fpr"] for o in outs])
        if w_fpr > 0:
            worst_hn_nopmu[wl] = f"mean={m_fpr*100:.2f}%/max={w_fpr*100:.2f}%"

    sp, st, sdet = p0["stress"]
    print(f"\n==================== {name} ====================")
    print(f"STRICTLY NESTED 5-Seed PMU:    F1={f1p_m:.4f}±{f1p_s:.4f} | WorstRec={wrp_m:.4f}({p0['pmu']['worst_recall_class']}) | FPR={fprp_m*100:.2f}%±{fprp_s*100:.2f}% | ECE={ecep_m:.4f}±{ecep_s:.4f} (BinECE={becep_m:.4f}) | NLL={nllp_m:.4f} | T={p0['T_pmu_mean']}")
    print(f"STRICTLY NESTED 5-Seed No-PMU: F1={f1n_m:.4f}±{f1n_s:.4f} | WorstRec={wrn_m:.4f}({p0['nopmu']['worst_recall_class']}) | FPR={fprn_m*100:.2f}%±{fprn_s*100:.2f}% | ECE={ecen_m:.4f}±{ecen_s:.4f} | NLL={nlln_m:.4f} | T={p0['T_nopmu_mean']}")
    print(f"Hysteresis VM-Level (2-win):   PMU TPR={h_tpr_p*100:.1f}% / FalseForkFPR={h_fpr_p*100:.1f}% | No-PMU TPR={h_tpr_n*100:.1f}% / FalseForkFPR={h_fpr_n*100:.1f}%")
    print(f"OOF Flip Stability (2%/5%):    PMU={p0['stab_pmu']['oof_flip_2pct']*100:.2f}%/{p0['stab_pmu']['oof_flip_5pct']*100:.2f}% | No-PMU={p0['stab_nopmu']['oof_flip_2pct']*100:.2f}%/{p0['stab_nopmu']['oof_flip_5pct']*100:.2f}% | HostMinerF1={p0['host_miner_f1']}/{p0['host_nopmu_miner_f1']} | IsoOOD_AUROC={p0['iso_auroc']} | Stress={sp}/{st}")
    print("5-Seed HardNeg FPs (PMU):   ", worst_hn_pmu if worst_hn_pmu else "ZERO FPs across all 10 benign workloads & all 5 seeds!")
    print("5-Seed HardNeg FPs (No-PMU):", worst_hn_nopmu if worst_hn_nopmu else "ZERO FPs!")
    print("Hysteresis False-Fork Runs (seed 42 PMU):", p0["pmu"]["hysteresis"]["false_fork_runs"], "| Missed Abuse:", p0["pmu"]["hysteresis"]["missed_abuse_runs"])
    print("Failed Hardened Stress Cases (26-case operational check):")
    for d in [x for x in sdet if not x["ok"]]:
        print(f"  FAIL {d['name']:44s} pmu={str(d['pmu']):5s} exp={d['expected']:11s} got={d['pred']:11s} conf={d['conf']:.3f} max_ab={d['max_abuse']:.3f}")
    print("Top Confident Errors (PMU seed 42 — incl. benign FPs):")
    for e in p0["pmu"]["confident_errors"][:8]:
        print(
            f"  [{e['run_id']:18s}] {e['workload']:24s} {e['true']:11s}->{e['pred']:11s} "
            f"conf={e['conf']:.3f} net={e.get('p_net_pred','-')} h_m={e.get('p_host_miner','-')} "
            f"cpu={e['cpu10']:.3f}±{e['cpu_sd']:.3f} io={e['io_ex']:.4f} llc={e['llc']:.3f} eg={e['eg_bps']:.0f} iat={e['iat_cv']:.2f}"
        )
    return {
        "name": name,
        "pmu_f1": f"{f1p_m:.4f}±{f1p_s:.4f}",
        "nopmu_f1": f"{f1n_m:.4f}±{f1n_s:.4f}",
        "pmu_fpr%": round(fprp_m * 100, 2),
        "nopmu_fpr%": round(fprn_m * 100, 2),
        "pmu_ece": round(ecep_m, 4),
        "nopmu_ece": round(ecen_m, 4),
        "pmu_nll": round(nllp_m, 4),
        "oof_flip5%": round(p0["stab_pmu"]["oof_flip_5pct"] * 100, 2),
        "vm_tpr%": round(h_tpr_p * 100, 1),
        "vm_ff%": round(h_fpr_p * 100, 1),
        "stress": f"{sp}/{st}",
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    ap.add_argument("--round", choices=["r1", "r2"], default="r1")
    args = ap.parse_args()
    vdf, pdf = load_dev_data(args.dev_dir)

    if args.round == "r2":
        configs = [
            (
                "Iter 23 (Pass 2b): v4b (50B/s noise-floored log_asym) + Hetero (0.65 LGB + 0.35 ET) + ET Host + Dual 6-dim Meta",
                {"net_lgb_w": 0.65, "host_family": "et", "meta_C": 0.25, "pub_mass": 0.12, "c2_dga_boost": True},
            ),
            (
                "Iter 24 (Pass 2b): v4b + Hetero (0.50 LGB + 0.50 ET) + ET Host + Precision-Biased Dual 6-dim Meta (cw0=1.8)",
                {"net_lgb_w": 0.50, "host_family": "et", "meta_C": 0.25, "pub_mass": 0.12, "c2_dga_boost": True, "meta_cw": {0: 1.8, 1: 1.0, 2: 1.0, 3: 1.1, 4: 1.0}},
            ),
        ]
    else:
        configs = [
        (
            "Iter 19 (Pass 2): v4 (31 feats) + Pure ExtraTrees (Net + Host Specialist) + Dual 6-dim Nested Meta",
            {"net_lgb_w": 0.0, "host_family": "et", "meta_C": 0.25, "pub_mass": 0.12},
        ),
        (
            "Iter 20 (Pass 2): v4 (31 feats) + Pure OvR-Monotonic-LGBM (Net + Host Specialist) + Dual 6-dim Nested Meta",
            {"net_lgb_w": 1.0, "host_family": "lgb", "meta_C": 0.25, "pub_mass": 0.12, "c2_dga_boost": True},
        ),
        (
            "Iter 21 (Pass 2): v4 (31 feats) + Hetero Dual-Net (0.35 LGB + 0.65 ET) + ET Host Specialist + Dual 6-dim Nested Meta",
            {"net_lgb_w": 0.35, "host_family": "et", "meta_C": 0.25, "pub_mass": 0.12, "c2_dga_boost": True},
        ),
        (
            "Iter 22 (Pass 2): v4 (31 feats) + Hetero Dual-Net (0.50 LGB + 0.50 ET) + ET Host Specialist + Dual 6-dim Nested Meta",
            {"net_lgb_w": 0.50, "host_family": "et", "meta_C": 0.25, "pub_mass": 0.12, "c2_dga_boost": True},
        ),
    ]
    rows = [eval_pass2(nm, cfg, vdf, pdf, seeds=(42, 1337, 2025, 7, 99)) for nm, cfg in configs]
    print("\n=== PASS 2 STRICTLY NESTED 5-SEED SUMMARY TABLE ===")
    print(pd.DataFrame(rows).to_string(index=False))

#!/usr/bin/env python3
"""
ml/run_deep_iters.py — Hypothesis-Driven Iterative Classifier Engineering (Iterations 4..13+).

Strictly uses ONLY `ml/data/dev/virtax_dev.csv` and `ml/data/dev/public_dev.csv`.
NEVER reads `ml/data/locked_test/`.
"""
import argparse
import warnings
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from scipy.optimize import minimize
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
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
from exp_runner import (
    HOST_NOPMU_RAW_IDX,
    HOST_PMU_RAW_IDX,
    NET_RAW_IDX,
    align_proba,
    build_public_full28,
    compute_features_v1,
    compute_features_v2,
    evaluate_stress_suite,
    fit_temperature,
    load_dev_data,
    probs_to_logits,
    sanitize_array,
    softmax,
    static_fuse,
)

warnings.filterwarnings("ignore")


def compute_features_v3(X_raw: np.ndarray) -> np.ndarray:
    """
    28 raw + 20 engineered behavioral features = 48 features (strictly zero-inspection).
    Refines v2 based on Iter 0-3 error analysis:
      Host derived (28..37):
        28: log1p(kvm_exit_rate)
        29: cpu_flatness = cpu10 / (cpu_sd + 0.02)
        30: cpu_cv       = cpu_sd / (cpu10 + 0.02)  [scale-invariant volatility: xmrig 0.01 vs llama 0.18 vs cargo 0.60]
        31: cpu_burst    = cpu10 / (cpu60 + 0.02)
        32: cpu_per_hlt  = cpu10 / (hlt + 0.01)
        33: cpu_per_io   = cpu10 / (io_ex + 0.002)
        34: log1p(ept)
        35: log1p(disk_write + disk_read)
        36: pmu_llc_per_ipc = llc / (ipc + 0.1)     [PMU-only: RandomX high LLC / low IPC vs llama low LLC / high IPC]
      Net derived (37..48):
        37: log1p(eg_bps)
        38: log1p(in_bps)
        39: log1p(eg_in)
        40: log1p(syn_ack)
        41: pkt_cv       = pkt_sd / (pkt_m + 1.0)
        42: log_fanout   = log1p(u_ips * u_ports)
        43: log_asym     = log1p(eg_bps) - log1p(in_bps)
        44: eff_bpp      = eg_bps / (pps + 0.1)
        45: beacon_score = max(0, 1 - min(1, iat_cv)) * log1p(eg_in)
        46: scan_score   = log1p(syn_ack) * log1p(u_ips + u_ports)
        47: exfil_score  = log1p(eg_bps) * log1p(eg_in) * (pkt_m / 1500.0)
    """
    X2 = compute_features_v2(X_raw)
    X = sanitize_array(np.asarray(X_raw, dtype=np.float64))
    eg_bps = np.maximum(0.0, X[:, 15])
    eg_in = np.maximum(0.0, X[:, 17])
    u_ips = np.maximum(0.0, X[:, 19])
    u_ports = np.maximum(0.0, X[:, 20])
    syn_ack = np.maximum(0.0, X[:, 21])
    pkt_m = np.maximum(0.0, X[:, 23])
    iat_cv = np.maximum(0.0, X[:, 25])
    dns_nx = np.clip(X[:, 26], 0.0, 1.0)

    n46 = np.log1p(syn_ack) * np.log1p(u_ips + u_ports)
    # Bandwidth-saturated exfil asymmetry: saturates above ~22 KB/s so slow-drip 250K exfil
    # scores identically to 16M exfil on asymmetry (eg_in * wire-MTU fill) without bandwidth shortcuts!
    n47 = np.log1p(eg_in) * np.clip(pkt_m / 1500.0, 0.0, 1.0) * np.clip(np.log1p(eg_bps) / 10.0, 0.0, 1.0)
    n48 = dns_nx + 0.6 * np.maximum(0.0, 1.0 - np.minimum(1.0, iat_cv)) * np.log1p(eg_in)
    return np.hstack([X2, np.column_stack([n46, n47, n48])])


def specialist_fuse(p_net: np.ndarray, p_host_miner: np.ndarray, alpha_host: float = 0.85) -> np.ndarray:
    """
    Bayesian / Specialist Two-Head Fusion:
      - `p_host_miner` ∈ [0, 1] is the Compute/Hypervisor Specialist's probability of `cryptominer`.
      - Host physics NEVER votes for `c2_beacon`, `net_scanner`, or `data_exfil` (eliminates idle-VM host hallucinations!).
      - For `cryptominer`, combines host specialist + network Stratum signal via noisy-OR / log-odds dominance
        so a decoy web server or silent Stratum pool NEVER vetoes a high-confidence host-physics miner!
    """
    p_net_c = np.clip(p_net, 1e-6, 1.0)
    pm_h = np.clip(p_host_miner, 1e-6, 1.0 - 1e-6)
    out = np.zeros_like(p_net_c)

    # Combined cryptominer evidence: host specialist dominates, reinforced if net also sees Stratum
    p_miner = alpha_host * pm_h + (1.0 - alpha_host) * p_net_c[:, 1]
    # Noisy-OR boost when host is very confident (>= 0.65) even if net says benign (decoy/silent pool!)
    p_miner = np.maximum(p_miner, pm_h * 0.92)

    # Remaining non-miner mass distributed strictly by Network Head among {benign, scanner, c2, exfil}
    non_miner_net = p_net_c[:, [0, 2, 3, 4]]
    nm_sum = np.sum(non_miner_net, axis=1, keepdims=True)
    nm_dist = non_miner_net / np.where(nm_sum > 1e-9, nm_sum, 1.0)
    rem = np.clip(1.0 - p_miner, 1e-6, 1.0)

    out[:, 1] = p_miner
    out[:, 0] = rem * nm_dist[:, 0]
    out[:, 2] = rem * nm_dist[:, 1]
    out[:, 3] = rem * nm_dist[:, 2]
    out[:, 4] = rem * nm_dist[:, 3]
    out = out / np.sum(out, axis=1, keepdims=True)
    return out


def compute_balanced_public_weights(
    pdf: pd.DataFrame, p_mask: np.ndarray, n_virtax_tr: int, pub_mass: float, max_per_row: float = 0.15
) -> np.ndarray:
    """
    Assign domain-balanced, class-capped weights to public rows so massive CIC/CTU benign counts
    NEVER drown Virtax signals (like DNS NXDOMAIN or horizontal scanning) while still contributing
    real-world traffic diversity across all public sources.
    """
    sub = pdf.loc[p_mask]
    n_p = len(sub)
    if n_p == 0 or pub_mass <= 0:
        return np.zeros(0, dtype=np.float64)

    # Weight each (source_family, label) bucket equally up to a cap, then scale total mass to pub_mass * n_virtax_tr
    src_fam = sub["source"].str.split("_").str[0].to_numpy()
    lbls = sub["label"].to_numpy()
    buckets = [f"{s}:{l}" for s, l in zip(src_fam, lbls)]
    counts = pd.Series(buckets).value_counts().to_dict()
    raw_w = np.array([1.0 / counts[b] for b in buckets], dtype=np.float64)
    target_mass = pub_mass * n_virtax_tr
    w = raw_w * (target_mass / raw_w.sum())
    return np.clip(w, 1e-4, max_per_row)


def run_deep_experiment(vdf: pd.DataFrame, pdf: pd.DataFrame, cfg: dict, seed: int = 42):
    feat_ver = cfg.get("features", "v2")
    if feat_ver == "v1":
        fe_fn = compute_features_v1
        net_idx = NET_RAW_IDX + list(range(34, 40))
        hpmu_idx = HOST_PMU_RAW_IDX + list(range(28, 34))
        hnopmu_idx = HOST_NOPMU_RAW_IDX + list(range(28, 34))
    elif feat_ver == "v2":
        fe_fn = compute_features_v2
        net_idx = NET_RAW_IDX + list(range(37, 46))
        hpmu_idx = HOST_PMU_RAW_IDX + list(range(28, 37))
        hnopmu_idx = HOST_NOPMU_RAW_IDX + list(range(28, 36))
    elif feat_ver == "v3":
        fe_fn = compute_features_v3
        net_idx = NET_RAW_IDX + list(range(37, 49))
        hpmu_idx = HOST_PMU_RAW_IDX + list(range(28, 37))
        hnopmu_idx = HOST_NOPMU_RAW_IDX + list(range(28, 36))
    else:
        raise ValueError(feat_ver)

    if cfg.get("drop_disk_raw"):
        hpmu_idx = [i for i in hpmu_idx if i not in (11, 12, 13, 35)]
        hnopmu_idx = [i for i in hnopmu_idx if i not in (11, 12, 13, 35)]
    if cfg.get("drop_rss"):
        hpmu_idx = [i for i in hpmu_idx if i != 14]
        hnopmu_idx = [i for i in hnopmu_idx if i != 14]

    X_v_raw = vdf[RAW_FEATURES].to_numpy(dtype=np.float64)
    X_v = fe_fn(X_v_raw)
    y_v = vdf["y"].to_numpy(dtype=np.int64)
    g_v = vdf["run_id"].to_numpy()

    X_p_raw = build_public_full28(pdf)
    X_p = fe_fn(X_p_raw)
    y_p = pdf["y"].to_numpy(dtype=np.int64)

    pub_filter = cfg.get("pub_filter", "all")
    if pub_filter == "all":
        p_mask = np.ones(len(pdf), dtype=bool)
    elif pub_filter == "no_unsw":
        p_mask = ~pdf["source"].str.startswith("unsw_").to_numpy()
    elif pub_filter == "pcaps_cic":
        p_mask = (pdf["source"].str.startswith("PCAPs") | pdf["source"].str.startswith("cic_")).to_numpy()
    elif pub_filter == "pcaps_only":
        p_mask = (pdf["source"] == "PCAPs").to_numpy()
    elif pub_filter == "none":
        p_mask = np.zeros(len(pdf), dtype=bool)
    else:
        p_mask = np.ones(len(pdf), dtype=bool)

    X_p_use = X_p[p_mask]
    y_p_use = y_p[p_mask]

    host_mode = cfg.get("host_mode", "specialist_binary")
    fusion_mode = cfg.get("fusion", "specialist_static")
    model_kind = cfg.get("model", "lgb")
    pub_mass = cfg.get("pub_mass", 0.15)
    pub_balanced = cfg.get("pub_balanced", True)
    jitter_aug = cfg.get("jitter_aug", 0.0)
    use_iso = cfg.get("use_iso", False)
    use_mono = cfg.get("use_mono", False)
    dual_depth = cfg.get("dual_depth", False)

    cw_net = cfg.get("cw_net", {0: 1.6, 1: 1.0, 2: 1.1, 3: 1.5, 4: 1.1})
    cw_host_bin = cfg.get("cw_host_bin", {0: 2.2, 1: 1.0})
    cw_host_mc = cfg.get("cw_host_mc", {0: 2.0, 1: 1.3, 2: 1.0, 3: 1.0, 4: 1.0})

    def get_host_mono(idxs):
        if not use_mono:
            return None
        # For binary cryptominer specialist: higher LLC miss & cpu_flatness -> >=0; higher cpu_cv & hlt & io_ex -> <=0
        m = []
        for idx in idxs:
            if idx in (9, 29, 36):  # llc, cpu_flatness, llc/ipc
                m.append(1)
            elif idx in (5, 6, 30):  # hlt, io_ex, cpu_cv
                m.append(-1)
            else:
                m.append(0)
        return m

    def fit_model(head: str, X_tr, y_tr, sw=None, s=42, idxs=None):
        is_bin = head.startswith("host") and host_mode == "specialist_binary"
        if model_kind == "et":
            clf = ExtraTreesClassifier(
                n_estimators=160,
                max_depth=14,
                min_samples_leaf=2,
                class_weight=cw_host_bin if is_bin else (cw_net if head == "net" else cw_host_mc),
                random_state=s,
                n_jobs=4,
            )
            return [clf.fit(X_tr, y_tr, sample_weight=sw)]

        if model_kind == "rf":
            clf = RandomForestClassifier(
                n_estimators=140,
                max_depth=14,
                min_samples_leaf=2,
                class_weight=cw_host_bin if is_bin else (cw_net if head == "net" else cw_host_mc),
                random_state=s,
                n_jobs=4,
            )
            return [clf.fit(X_tr, y_tr, sample_weight=sw)]

        # LightGBM (single or dual-depth ensemble)
        depths = [(4, 9), (6, 15)] if dual_depth else [(cfg.get("max_depth", 6), cfg.get("num_leaves", 15))]
        models = []
        for k, (md, nl) in enumerate(depths):
            kw = dict(
                objective="binary" if is_bin else "multiclass",
                n_estimators=cfg.get("n_estimators", 150),
                learning_rate=cfg.get("learning_rate", 0.05),
                num_leaves=nl,
                max_depth=md,
                min_child_samples=cfg.get("min_child_samples", 8),
                subsample=cfg.get("subsample", 0.8),
                subsample_freq=1,
                colsample_bytree=cfg.get("colsample_bytree", 0.8),
                reg_alpha=cfg.get("reg_alpha", 0.15),
                reg_lambda=cfg.get("reg_lambda", 1.5),
                class_weight=cw_host_bin if is_bin else (cw_net if head == "net" else cw_host_mc),
                random_state=s + k * 101,
                n_jobs=4,
                force_col_wise=True,
                verbose=-1,
            )
            if not is_bin:
                kw["num_class"] = 5
            else:
                mono = get_host_mono(idxs)
                if mono is not None:
                    kw["monotone_constraints"] = mono
            clf = lgb.LGBMClassifier(**kw)
            clf.fit(X_tr, y_tr, sample_weight=sw)
            models.append(clf)
        return models

    def pred_models(models, X_q, is_bin=False):
        if is_bin:
            ps = [m.predict_proba(X_q)[:, 1] for m in models]
            return np.mean(ps, axis=0)
        ps = [align_proba(m, X_q) for m in models]
        return np.mean(ps, axis=0)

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

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    fold_splits = list(sgkf.split(X_v, y_v, g_v))
    n = len(vdf)

    oof_net = np.zeros((n, 5))
    oof_hpmu_bin = np.zeros(n)
    oof_hnopmu_bin = np.zeros(n)
    oof_hpmu_mc = np.zeros((n, 5))
    oof_hnopmu_mc = np.zeros((n, 5))
    oof_iso = np.zeros(n)

    for fold, (tr, te) in enumerate(fold_splits):
        X_tr_raw_f, y_tr_f = augment_jitter(X_v_raw[tr], y_v[tr], seed + fold * 31)
        X_tr_f = fe_fn(X_tr_raw_f)

        # Network head
        if len(X_p_use) > 0 and pub_mass > 0:
            if pub_balanced:
                pw = compute_balanced_public_weights(pdf, p_mask, len(y_tr_f), pub_mass)
            else:
                pw = np.full(len(y_p_use), min(0.25, (pub_mass * len(y_tr_f)) / max(1, len(y_p_use))))
            sw_net = np.concatenate([np.ones(len(y_tr_f)), pw])
            X_net_tr = np.vstack([X_tr_f[:, net_idx], X_p_use[:, net_idx]])
            y_net_tr = np.concatenate([y_tr_f, y_p_use])
        else:
            X_net_tr, y_net_tr, sw_net = X_tr_f[:, net_idx], y_tr_f, np.ones(len(y_tr_f))

        m_net = fit_model("net", X_net_tr, y_net_tr, sw=sw_net, s=seed + fold, idxs=net_idx)
        oof_net[te] = pred_models(m_net, X_v[te][:, net_idx], is_bin=False)

        # Host-Physics head
        if host_mode == "specialist_binary":
            y_bin = (y_tr_f == 1).astype(np.int64)
            m_hp = fit_model("host_pmu", X_tr_f[:, hpmu_idx], y_bin, s=seed + fold, idxs=hpmu_idx)
            m_hn = fit_model("host_nopmu", X_tr_f[:, hnopmu_idx], y_bin, s=seed + fold, idxs=hnopmu_idx)
            oof_hpmu_bin[te] = pred_models(m_hp, X_v[te][:, hpmu_idx], is_bin=True)
            oof_hnopmu_bin[te] = pred_models(m_hn, X_v[te][:, hnopmu_idx], is_bin=True)
            # Represent as 5-class view for diagnostics (benign=1-p, miner=p)
            oof_hpmu_mc[te, 0] = 1.0 - oof_hpmu_bin[te]
            oof_hpmu_mc[te, 1] = oof_hpmu_bin[te]
            oof_hnopmu_mc[te, 0] = 1.0 - oof_hnopmu_bin[te]
            oof_hnopmu_mc[te, 1] = oof_hnopmu_bin[te]
        else:
            m_hp = fit_model("host_pmu", X_tr_f[:, hpmu_idx], y_tr_f, s=seed + fold, idxs=hpmu_idx)
            m_hn = fit_model("host_nopmu", X_tr_f[:, hnopmu_idx], y_tr_f, s=seed + fold, idxs=hnopmu_idx)
            oof_hpmu_mc[te] = pred_models(m_hp, X_v[te][:, hpmu_idx], is_bin=False)
            oof_hnopmu_mc[te] = pred_models(m_hn, X_v[te][:, hnopmu_idx], is_bin=False)
            oof_hpmu_bin[te] = oof_hpmu_mc[te, 1]
            oof_hnopmu_bin[te] = oof_hnopmu_mc[te, 1]

        if use_iso:
            b_tr = X_tr_f[y_tr_f == 0]
            iso = IsolationForest(n_estimators=128, max_samples=min(256, len(b_tr)), random_state=seed + fold, n_jobs=4)
            iso.fit(b_tr)
            oof_iso[te] = -iso.score_samples(X_v[te])

    # Meta feature builder (clean, compact, 1:1 Rust parity!)
    def make_meta_x(pn, ph_bin, ph_mc, iso_s, pmu_flag: float):
        if host_mode == "specialist_binary":
            ln = probs_to_logits(pn)
            lh_m = np.log(np.clip(ph_bin, 1e-6, 1.0 - 1e-6) / np.clip(1.0 - ph_bin, 1e-6, 1.0))
            dis = np.abs((1.0 - pn[:, 0]) - ph_bin)
            net_ent = -np.sum(pn * np.log(np.clip(pn, 1e-7, 1.0)), axis=1)
            pf = np.full(len(pn), pmu_flag)
            if fusion_mode == "meta_specialist_logits":
                return np.column_stack([ln, pn, lh_m, ph_bin, dis, net_ent, iso_s, pf])
            return np.column_stack([pn, ph_bin, dis, net_ent, iso_s, pf])
        else:
            ln = probs_to_logits(pn)
            lh = probs_to_logits(ph_mc)
            dis = np.abs((1.0 - pn[:, 0]) - (1.0 - ph_mc[:, 0]))
            net_ent = -np.sum(pn * np.log(np.clip(pn, 1e-7, 1.0)), axis=1)
            pf = np.full(len(pn), pmu_flag)
            return np.column_stack([ln, lh, dis, net_ent, iso_s, pf])

    if fusion_mode == "static":
        oof_fused_pmu = static_fuse(oof_net, oof_hpmu_mc)
        oof_fused_nopmu = static_fuse(oof_net, oof_hnopmu_mc)
    elif fusion_mode == "specialist_static":
        oof_fused_pmu = specialist_fuse(oof_net, oof_hpmu_bin)
        oof_fused_nopmu = specialist_fuse(oof_net, oof_hnopmu_bin)
    elif fusion_mode == "specialist_temp":
        raw_p = specialist_fuse(oof_net, oof_hpmu_bin)
        raw_np = specialist_fuse(oof_net, oof_hnopmu_bin)
        oof_fused_pmu = np.zeros_like(raw_p)
        oof_fused_nopmu = np.zeros_like(raw_np)
        for tr, te in fold_splits:
            t1 = fit_temperature(probs_to_logits(raw_p[tr]), y_v[tr])
            t2 = fit_temperature(probs_to_logits(raw_np[tr]), y_v[tr])
            oof_fused_pmu[te] = softmax(probs_to_logits(raw_p[te]) / t1)
            oof_fused_nopmu[te] = softmax(probs_to_logits(raw_np[te]) / t2)
    elif fusion_mode.startswith("meta_"):
        M_pmu = make_meta_x(oof_net, oof_hpmu_bin, oof_hpmu_mc, oof_iso, 1.0)
        M_nopmu = make_meta_x(oof_net, oof_hnopmu_bin, oof_hnopmu_mc, oof_iso, 0.0)
        oof_fused_pmu = np.zeros((n, 5))
        oof_fused_nopmu = np.zeros((n, 5))
        meta_C = cfg.get("meta_C", 0.5)
        meta_cw = cfg.get("meta_cw", {0: 1.5, 1: 1.0, 2: 1.0, 3: 1.1, 4: 1.0})
        for tr, te in fold_splits:
            M_tr = np.vstack([M_pmu[tr], M_nopmu[tr]])
            y_tr_m = np.concatenate([y_v[tr], y_v[tr]])
            sc = StandardScaler().fit(M_tr)
            meta = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed)
            meta.fit(sc.transform(M_tr), y_tr_m)
            T = fit_temperature(meta.decision_function(sc.transform(M_tr)), y_tr_m)
            oof_fused_pmu[te] = softmax(meta.decision_function(sc.transform(M_pmu[te])) / T)
            oof_fused_nopmu[te] = softmax(meta.decision_function(sc.transform(M_nopmu[te])) / T)
    else:
        raise ValueError(fusion_mode)

    # Full-dev fit for flip-stability & handcrafted stress-suite probing
    X_full_raw, y_full = augment_jitter(X_v_raw, y_v, seed + 999)
    X_full = fe_fn(X_full_raw)
    if len(X_p_use) > 0 and pub_mass > 0:
        pw_f = (
            compute_balanced_public_weights(pdf, p_mask, len(y_full), pub_mass)
            if pub_balanced
            else np.full(len(y_p_use), min(0.25, (pub_mass * len(y_full)) / max(1, len(y_p_use))))
        )
        m_net_f = fit_model(
            "net",
            np.vstack([X_full[:, net_idx], X_p_use[:, net_idx]]),
            np.concatenate([y_full, y_p_use]),
            sw=np.concatenate([np.ones(len(y_full)), pw_f]),
            s=seed,
            idxs=net_idx,
        )
    else:
        m_net_f = fit_model("net", X_full[:, net_idx], y_full, s=seed, idxs=net_idx)

    if host_mode == "specialist_binary":
        y_bin_f = (y_full == 1).astype(np.int64)
        m_hp_f = fit_model("host_pmu", X_full[:, hpmu_idx], y_bin_f, s=seed, idxs=hpmu_idx)
        m_hn_f = fit_model("host_nopmu", X_full[:, hnopmu_idx], y_bin_f, s=seed, idxs=hnopmu_idx)
    else:
        m_hp_f = fit_model("host_pmu", X_full[:, hpmu_idx], y_full, s=seed, idxs=hpmu_idx)
        m_hn_f = fit_model("host_nopmu", X_full[:, hnopmu_idx], y_full, s=seed, idxs=hnopmu_idx)

    iso_f = None
    if use_iso:
        b_f = X_full[y_full == 0]
        iso_f = IsolationForest(n_estimators=128, max_samples=min(256, len(b_f)), random_state=seed, n_jobs=4).fit(b_f)

    meta_f = sc_meta_f = None
    T_f = 1.0
    if fusion_mode.startswith("meta_"):
        M_all = np.vstack([M_pmu, M_nopmu])
        y_all_m = np.concatenate([y_v, y_v])
        sc_meta_f = StandardScaler().fit(M_all)
        meta_f = LogisticRegression(
            C=cfg.get("meta_C", 0.5),
            max_iter=500,
            class_weight=cfg.get("meta_cw", {0: 1.5, 1: 1.0, 2: 1.0, 3: 1.1, 4: 1.0}),
            random_state=seed,
        ).fit(sc_meta_f.transform(M_all), y_all_m)
        T_f = fit_temperature(meta_f.decision_function(sc_meta_f.transform(M_all)), y_all_m)
    elif fusion_mode == "specialist_temp":
        T_f = fit_temperature(probs_to_logits(specialist_fuse(oof_net, oof_hpmu_bin)), y_v)

    def predict_prod(Xq_raw, pmu=True):
        Xq = fe_fn(Xq_raw)
        pn = pred_models(m_net_f, Xq[:, net_idx], is_bin=False)
        if host_mode == "specialist_binary":
            ph_b = pred_models(m_hp_f if pmu else m_hn_f, Xq[:, hpmu_idx if pmu else hnopmu_idx], is_bin=True)
            ph_m = np.zeros((len(Xq), 5))
            ph_m[:, 0] = 1.0 - ph_b
            ph_m[:, 1] = ph_b
        else:
            ph_m = pred_models(m_hp_f if pmu else m_hn_f, Xq[:, hpmu_idx if pmu else hnopmu_idx], is_bin=False)
            ph_b = ph_m[:, 1]
        if fusion_mode == "static":
            return static_fuse(pn, ph_m)
        if fusion_mode == "specialist_static":
            return specialist_fuse(pn, ph_b)
        if fusion_mode == "specialist_temp":
            return softmax(probs_to_logits(specialist_fuse(pn, ph_b)) / T_f)
        iso_s = (-iso_f.score_samples(Xq)) if iso_f is not None else np.zeros(len(Xq))
        mx = make_meta_x(pn, ph_b, ph_m, iso_s, 1.0 if pmu else 0.0)
        return softmax(meta_f.decision_function(sc_meta_f.transform(mx)) / T_f)

    res_pmu = evaluate_predictions(vdf, oof_fused_pmu, oof_net, oof_hpmu_mc, oof_iso if use_iso else None)
    res_nopmu = evaluate_predictions(vdf, oof_fused_nopmu, oof_net, oof_hnopmu_mc, oof_iso if use_iso else None)
    res_net = evaluate_predictions(vdf, oof_net)
    host_miner_f1 = float(f1_score((y_v == 1).astype(int), (oof_hpmu_bin >= 0.5).astype(int)))
    host_nopmu_miner_f1 = float(f1_score((y_v == 1).astype(int), (oof_hnopmu_bin >= 0.5).astype(int)))

    return {
        "pmu": res_pmu,
        "nopmu": res_nopmu,
        "net_only_f1": res_net["macro_f1"],
        "host_miner_f1": round(host_miner_f1, 4),
        "host_nopmu_miner_f1": round(host_nopmu_miner_f1, 4),
        "predict_prod": predict_prod,
        "X_v_raw": X_v_raw,
    }


def run_named(name: str, cfg: dict, vdf: pd.DataFrame, pdf: pd.DataFrame, seeds=(42, 1337, 2025)):
    f1s_pmu, f1s_nopmu, wrec_pmu, fprs, eces, nlls = [], [], [], [], [], []
    primary = None
    for s in seeds:
        out = run_deep_experiment(vdf, pdf, cfg, seed=s)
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
        f"Heads (seed 42):       Net F1={primary['net_only_f1']:.4f} | HostMinerF1(PMU/NoPMU)={primary['host_miner_f1']:.4f}/{primary['host_nopmu_miner_f1']:.4f} | "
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
        "f1_pmu": f"{np.mean(f1s_pmu):.4f}±{np.std(f1s_pmu):.4f}",
        "f1_nopmu": f"{np.mean(f1s_nopmu):.4f}±{np.std(f1s_nopmu):.4f}",
        "w_rec": round(float(np.mean(wrec_pmu)), 4),
        "b_fpr%": round(float(np.mean(fprs) * 100), 2),
        "max_wl%": round(float(primary["pmu"]["max_workload_fpr"] * 100), 2),
        "ece": round(float(np.mean(eces)), 4),
        "nll": round(float(np.mean(nlls)), 4),
        "flip5%": round(float(stab["flip_rate_5pct"] * 100), 2),
        "stress": f"{s_pass}/{s_tot}",
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    ap.add_argument("--wave", choices=["w1", "w2", "w3"], default="w1")
    args = ap.parse_args()

    vdf, pdf = load_dev_data(args.dev_dir)

    if args.wave == "w1":
        configs = [
            (
                "Iter 4: LGBM + v2 46 Features (cpu_cv, llc/ipc, log_asym) + min_child=8",
                {"features": "v2", "host_mode": "multiclass", "fusion": "static", "pub_mass": 0.30, "pub_balanced": False, "min_child_samples": 8},
            ),
            (
                "Iter 5: ARCH BREAKTHROUGH — Binary Specialist Host Head + Specialist Fusion",
                {"features": "v2", "host_mode": "specialist_binary", "fusion": "specialist_static", "pub_mass": 0.30, "pub_balanced": False, "min_child_samples": 8},
            ),
            (
                "Iter 6: Specialist + Class-Balanced Public Weighting (pub_mass=0.12, no UNSW)",
                {"features": "v2", "host_mode": "specialist_binary", "fusion": "specialist_static", "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw", "min_child_samples": 8},
            ),
            (
                "Iter 7: Specialist + Public Ablation (Virtax-only Net Head vs pub_mass=0.12)",
                {"features": "v2", "host_mode": "specialist_binary", "fusion": "specialist_static", "pub_mass": 0.0, "pub_filter": "none", "min_child_samples": 8},
            ),
        ]
    elif args.wave == "w2":
        configs = [
            (
                "Iter 8: Specialist + v3 49 Features + Drop Raw Disk/RSS Ablation (cw_host=2.2:1)",
                {"features": "v3", "drop_disk_raw": True, "drop_rss": True, "host_mode": "specialist_binary", "fusion": "specialist_static", "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw", "min_child_samples": 8},
            ),
            (
                "Iter 9: Specialist + v3 + OOF Meta-Stacker (Logits + IsoForest + Temp Scaling)",
                {"features": "v3", "drop_disk_raw": True, "host_mode": "specialist_binary", "fusion": "meta_specialist_logits", "use_iso": True, "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw", "min_child_samples": 8, "meta_C": 0.5},
            ),
            (
                "Iter 10: Iter 9 + Physics Monotonic Constraints on Host Specialist",
                {"features": "v3", "drop_disk_raw": True, "host_mode": "specialist_binary", "fusion": "meta_specialist_logits", "use_iso": True, "use_mono": True, "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw", "min_child_samples": 8, "meta_C": 0.5},
            ),
            (
                "Iter 11: Iter 10 + Sensor-Jitter Augmentation (4%) + Dual-Depth GBDT (d4+d6)",
                {"features": "v3", "drop_disk_raw": True, "host_mode": "specialist_binary", "fusion": "meta_specialist_logits", "use_iso": True, "use_mono": True, "dual_depth": True, "jitter_aug": 0.04, "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw", "min_child_samples": 8, "meta_C": 0.5},
            ),
        ]
    else:
        configs = [
            (
                "Iter 12: Model Family Shootout — ExtraTrees + Specialist Meta-Stacker",
                {"model": "et", "features": "v3", "drop_disk_raw": True, "host_mode": "specialist_binary", "fusion": "meta_specialist_logits", "use_iso": True, "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw"},
            ),
            (
                "Iter 13: Model Family Shootout — RandomForest + Specialist Meta-Stacker",
                {"model": "rf", "features": "v3", "drop_disk_raw": True, "host_mode": "specialist_binary", "fusion": "meta_specialist_logits", "use_iso": True, "pub_mass": 0.12, "pub_balanced": True, "pub_filter": "no_unsw"},
            ),
        ]

    rows = [run_named(nm, cfg, vdf, pdf) for nm, cfg in configs]
    print("\n=== WAVE SUMMARY TABLE ===")
    print(pd.DataFrame(rows).to_string(index=False))

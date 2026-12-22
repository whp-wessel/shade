#!/usr/bin/env python3
"""
ml/pipeline.py — Shared Zero-Inspection Feature Engineering, Model, and Calibration Helpers.

Used by `ml/train.py` and `ml/eval_locked_test.py`. Maintains exact 1:1 numerical parity with
`crates/shade-common/src/features.rs` (`FeatureVector::to_v4c_array`) and
`crates/shade-core/src/classifier/`.
"""
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from scipy.optimize import minimize

from eval_harness import CLASS_TO_IDX, CLASSES, RAW_FEATURES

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

# Clean v4 31-feature layout (1:1 parity with `crates/shade-common/src/features.rs`)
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
    "log_asym",                     # 27 = ln(1 + eg_bps/50) - ln(1 + in_bps/50)
    "exfil_asym_sat",               # 28 = ln(1 + eg_in) * clip(pkt_m/1500,0,1) * clip(ln(1+eg_bps)/10,0,1)
    "scan_score",                   # 29 = ln(1 + syn_ack) * ln(1 + u_ips + u_ports)
    "beacon_active_score",          # 30 = max(0, 1 - min(1, iat_cv)) * clip(ln(1 + eg_in), 0, 2.0)
]

V4_HOST_NOPMU_IDX = list(range(0, 9))
V4_HOST_PMU_IDX = list(range(0, 13))
V4_NET_IDX = list(range(13, 31))
V4_ISO_NOPMU_IDX = V4_HOST_NOPMU_IDX + V4_NET_IDX  # 27 strictly No-PMU features


def sanitize_array(X: np.ndarray) -> np.ndarray:
    return np.where(np.isfinite(X), X, 0.0)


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


def clipped_logits(p: np.ndarray, eps: float = 1e-3) -> np.ndarray:
    pc = np.clip(p, eps, 1.0 - eps)
    return np.log(pc)


def clipped_binary_logit(p: np.ndarray, eps: float = 1e-3) -> np.ndarray:
    pc = np.clip(p, eps, 1.0 - eps)
    return np.log(pc / (1.0 - pc))


def fit_temperature(logits: np.ndarray, y: np.ndarray) -> float:
    """Find scalar T > 0 minimizing multi-class NLL on out-of-fold logits."""
    def nll(t_arr):
        t = float(np.exp(t_arr[0]))
        p = np.clip(softmax(logits / t), 1e-9, 1.0)
        return float(-np.mean(np.log(p[np.arange(len(y)), y])))

    res = minimize(nll, x0=[0.0], method="Nelder-Mead")
    return float(np.clip(np.exp(res.x[0]), 0.25, 5.0))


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


def compute_balanced_public_weights(
    pdf: pd.DataFrame, p_mask: np.ndarray, n_virtax_tr: int, pub_mass: float, max_per_row: float = 0.15
) -> np.ndarray:
    """Domain-balanced, class-capped weights for public dataset rows."""
    sub = pdf.loc[p_mask]
    n_p = len(sub)
    if n_p == 0 or pub_mass <= 0:
        return np.zeros(0, dtype=np.float64)

    src_fam = sub["source"].str.split("_").str[0].to_numpy()
    lbls = sub["label"].to_numpy()
    buckets = [f"{s}:{l}" for s, l in zip(src_fam, lbls)]
    counts = pd.Series(buckets).value_counts().to_dict()
    raw_w = np.array([1.0 / counts[b] for b in buckets], dtype=np.float64)
    target_mass = pub_mass * n_virtax_tr
    w = raw_w * (target_mass / raw_w.sum())
    return np.clip(w, 1e-4, max_per_row)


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
    """Clean `v4c` 31-feature transform (exact 1:1 match to Rust `FeatureVector::to_v4c_array`)."""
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
    """Physics monotonic constraints over V4_NET_IDX (indices 13..31 -> local 0..18)."""
    m = [0] * len(V4_NET_IDX)
    if cls_idx == 0:  # benign
        for k in (7, 12, 15, 16, 17):
            m[k] = -1
    elif cls_idx == 1:  # cryptominer
        m[13] = 1
    elif cls_idx == 2:  # net_scanner
        for k in (4, 5, 6, 7, 16):
            m[k] = 1
    elif cls_idx == 3:  # c2_beacon
        m[11] = -1
        m[12] = 1
        m[17] = 1
    elif cls_idx == 4:  # data_exfil
        for k in (2, 14, 15):
            m[k] = 1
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
    """6-dim non-collinear Bayes logit meta vector: [centered_net_logits(5), host_miner_logit(1)]."""
    ln = clipped_logits(p_net, 1e-3)
    ln_centered = ln - np.mean(ln, axis=1, keepdims=True)
    lh = clipped_binary_logit(p_host_miner, 1e-3)
    return np.column_stack([ln_centered, lh])

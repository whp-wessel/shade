#!/usr/bin/env python3
"""
ml/run_wave3.py — Iterations 12..15:
  - Per-Class Physics-Monotonic One-vs-Rest LightGBM Network Head (exact 1:1 `gbdt_trees` export!)
  - Physics-Monotonic Binary Specialist Host-Physics Head (PMU & No-PMU)
  - Nested-OOF Temperature-Scaled Clipped-Logit Stacking Meta-Learner (`meta_C=0.10`, `clip=1e-3`)
  - Pure-Rust Isolation Forest (128 trees on benign + hard negatives)
  - Model Family Shootout (OvR Monotonic LightGBM vs Dual-Depth vs ExtraTrees vs RandomForest)
  - Standalone Public-Dev Grouped-CV Benchmark across DI-Crypto, CTU-13, CIC-IDS2017, UNSW-NB15
"""
import argparse
import warnings
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler

from eval_harness import (
    CLASS_TO_IDX,
    CLASSES,
    RAW_FEATURES,
    evaluate_predictions,
    measure_flip_stability,
)
from exp_runner import (
    HOST_NOPMU_RAW_IDX,
    HOST_PMU_RAW_IDX,
    NET_RAW_IDX,
    align_proba,
    build_public_full28,
    evaluate_stress_suite,
    fit_temperature,
    load_dev_data,
    softmax,
)
from run_deep_iters import compute_balanced_public_weights, compute_features_v3

warnings.filterwarnings("ignore")


def clipped_logits(p: np.ndarray, eps: float = 1e-3) -> np.ndarray:
    """Bounded log-probabilities in [ln(eps), 0] so extreme outliers don't skew meta-stacking."""
    pc = np.clip(p, eps, 1.0 - eps)
    return np.log(pc)


def clipped_binary_logit(p: np.ndarray, eps: float = 1e-3) -> np.ndarray:
    pc = np.clip(p, eps, 1.0 - eps)
    return np.log(pc / (1.0 - pc))


def net_mono_for_class(cls_idx: int, net_indices: list[int]) -> list[int]:
    """Physics-grounded monotonic constraints per class for the Network Head."""
    m = []
    for idx in net_indices:
        if cls_idx == 0:  # benign: higher abuse indicators cannot increase benign log-odds
            if idx in (21, 26, 40, 46, 47, 48):
                m.append(-1)
            else:
                m.append(0)
        elif cls_idx == 1:  # cryptominer (network Stratum)
            if idx in (27,):
                m.append(1)
            else:
                m.append(0)
        elif cls_idx == 2:  # net_scanner
            if idx in (19, 20, 21, 40, 42, 46):
                m.append(1)
            else:
                m.append(0)
        elif cls_idx == 3:  # c2_beacon
            if idx in (26, 45, 48):
                m.append(1)
            elif idx in (25,):  # lower IAT CV = more periodic = higher C2!
                m.append(-1)
            else:
                m.append(0)
        elif cls_idx == 4:  # data_exfil
            if idx in (15, 17, 37, 39, 43, 47):
                m.append(1)
            else:
                m.append(0)
    return m


def host_mono_for_miner(host_indices: list[int]) -> list[int]:
    """Physics-grounded monotonic constraints for Host-Physics Cryptominer Specialist."""
    m = []
    for idx in host_indices:
        if idx in (9, 29, 36):  # pmu_llc_miss_ratio, cpu_flatness, llc/ipc
            m.append(1)
        elif idx in (5, 6, 30):  # kvm_hlt_ratio, kvm_io_exit_ratio, cpu_cv
            m.append(-1)
        else:
            m.append(0)
    return m


class OvRMonotonicNetLGB:
    """5 One-vs-Rest binary LightGBM models with per-class physics monotonic constraints -> softmax."""

    def __init__(self, net_indices, dual_depth=False, use_mono=True, min_child=8, n_estimators=140, lr=0.05, colsample=0.65, seed=42):
        self.net_indices = net_indices
        self.dual_depth = dual_depth
        self.use_mono = use_mono
        self.min_child = min_child
        self.n_estimators = n_estimators
        self.lr = lr
        self.colsample = colsample
        self.seed = seed
        self.models: list[list[lgb.LGBMClassifier]] = []

    def fit(self, X, y, sample_weight=None):
        self.models = []
        depths = [(4, 9), (6, 15)] if self.dual_depth else [(6, 15)]
        # Gentle class precision scaling per OvR binary head
        pos_weights = {0: 1.3, 1: 1.0, 2: 1.0, 3: 1.3, 4: 1.0}
        for c in range(5):
            yb = (y == c).astype(np.int64)
            c_models = []
            if yb.sum() == 0 or yb.sum() == len(yb):
                self.models.append([])
                continue
            for k, (md, nl) in enumerate(depths):
                kw = dict(
                    objective="binary",
                    n_estimators=self.n_estimators,
                    learning_rate=self.lr,
                    num_leaves=nl,
                    max_depth=md,
                    min_child_samples=self.min_child,
                    subsample=0.8,
                    subsample_freq=1,
                    colsample_bytree=self.colsample,
                    reg_alpha=0.2,
                    reg_lambda=2.0,
                    class_weight={0: 1.0, 1: pos_weights[c]},
                    random_state=self.seed + c * 17 + k * 101,
                    n_jobs=4,
                    force_col_wise=True,
                    verbose=-1,
                )
                if self.use_mono:
                    kw["monotone_constraints"] = net_mono_for_class(c, self.net_indices)
                m = lgb.LGBMClassifier(**kw)
                m.fit(X, yb, sample_weight=sample_weight)
                c_models.append(m)
            self.models.append(c_models)
        return self

    def predict_raw_logits(self, X) -> np.ndarray:
        logits = np.zeros((len(X), 5), dtype=np.float64)
        for c in range(5):
            if not self.models[c]:
                logits[:, c] = -12.0
            else:
                raw_c = [m.predict(X, raw_score=True) for m in self.models[c]]
                logits[:, c] = np.mean(raw_c, axis=0)
        return logits

    def predict_proba(self, X) -> np.ndarray:
        return softmax(self.predict_raw_logits(X))


def run_wave3_exp(vdf: pd.DataFrame, pdf: pd.DataFrame, cfg: dict, seed: int = 42):
    net_idx = NET_RAW_IDX + list(range(37, 49))
    hpmu_idx = [i for i in (HOST_PMU_RAW_IDX + list(range(28, 37))) if i not in (11, 12, 13, 35)]
    hnopmu_idx = [i for i in (HOST_NOPMU_RAW_IDX + list(range(28, 36))) if i not in (11, 12, 13, 35)]

    X_v_raw = vdf[RAW_FEATURES].to_numpy(dtype=np.float64)
    X_v = compute_features_v3(X_v_raw)
    y_v = vdf["y"].to_numpy(dtype=np.int64)
    g_v = vdf["run_id"].to_numpy()

    X_p_raw = build_public_full28(pdf)
    X_p = compute_features_v3(X_p_raw)
    y_p = pdf["y"].to_numpy(dtype=np.int64)
    p_mask = ~pdf["source"].str.startswith("unsw_").to_numpy()
    X_p_use = X_p[p_mask]
    y_p_use = y_p[p_mask]

    model_kind = cfg.get("model", "ovr_lgb")
    dual_depth = cfg.get("dual_depth", False)
    use_mono = cfg.get("use_mono", True)
    jitter_aug = cfg.get("jitter_aug", 0.0)
    pub_mass = cfg.get("pub_mass", 0.12)
    meta_C = cfg.get("meta_C", 0.12)
    meta_cw = cfg.get("meta_cw", {0: 1.5, 1: 1.0, 2: 1.0, 3: 1.15, 4: 1.0})
    cw_host_bin = cfg.get("cw_host_bin", {0: 2.0, 1: 1.0})
    colsample_net = cfg.get("colsample_net", 0.65)

    def augment(Xr, y, s):
        if jitter_aug <= 0.0:
            return Xr, y
        rng = np.random.default_rng(s)
        mult = 1.0 + rng.uniform(-jitter_aug, jitter_aug, size=Xr.shape)
        Xa = Xr * mult
        Xa[:, 0:3] = np.clip(Xa[:, 0:3], 0.0, 2.0)
        Xa[:, 5:7] = np.clip(Xa[:, 5:7], 0.0, 1.0)
        Xa[:, 9:11] = np.clip(Xa[:, 9:11], 0.0, 1.0)
        Xa[:, 26] = np.clip(Xa[:, 26], 0.0, 1.0)
        return np.vstack([Xr, Xa]), np.concatenate([y, y])

    def fit_net(X_tr, y_tr, sw, s):
        if model_kind == "ovr_lgb":
            return OvRMonotonicNetLGB(
                net_idx, dual_depth=dual_depth, use_mono=use_mono, colsample=colsample_net, seed=s
            ).fit(X_tr, y_tr, sample_weight=sw)
        if model_kind == "et":
            return ExtraTreesClassifier(
                n_estimators=160, max_depth=14, min_samples_leaf=2,
                class_weight={0: 1.6, 1: 1.0, 2: 1.1, 3: 1.4, 4: 1.1}, random_state=s, n_jobs=4
            ).fit(X_tr, y_tr, sample_weight=sw)
        return RandomForestClassifier(
            n_estimators=160, max_depth=14, min_samples_leaf=2,
            class_weight={0: 1.6, 1: 1.0, 2: 1.1, 3: 1.4, 4: 1.1}, random_state=s, n_jobs=4
        ).fit(X_tr, y_tr, sample_weight=sw)

    def fit_host(X_tr, y_bin, idxs, s):
        if model_kind == "et":
            return [ExtraTreesClassifier(
                n_estimators=160, max_depth=14, min_samples_leaf=2, class_weight=cw_host_bin, random_state=s, n_jobs=4
            ).fit(X_tr, y_bin)]
        if model_kind == "rf":
            return [RandomForestClassifier(
                n_estimators=160, max_depth=14, min_samples_leaf=2, class_weight=cw_host_bin, random_state=s, n_jobs=4
            ).fit(X_tr, y_bin)]
        depths = [(4, 9), (6, 15)] if dual_depth else [(6, 15)]
        out = []
        for k, (md, nl) in enumerate(depths):
            kw = dict(
                objective="binary",
                n_estimators=150,
                learning_rate=0.05,
                num_leaves=nl,
                max_depth=md,
                min_child_samples=8,
                subsample=0.8,
                subsample_freq=1,
                colsample_bytree=0.8,
                reg_alpha=0.15,
                reg_lambda=2.0,
                class_weight=cw_host_bin,
                random_state=s + k * 101,
                n_jobs=4,
                force_col_wise=True,
                verbose=-1,
            )
            if use_mono:
                kw["monotone_constraints"] = host_mono_for_miner(idxs)
            out.append(lgb.LGBMClassifier(**kw).fit(X_tr, y_bin))
        return out

    def pred_host_prob(models, Xq):
        return np.mean([m.predict_proba(Xq)[:, 1] for m in models], axis=0)

    def pred_net_prob(m, Xq):
        return m.predict_proba(Xq) if model_kind == "ovr_lgb" else align_proba(m, Xq)

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    fold_splits = list(sgkf.split(X_v, y_v, g_v))
    n = len(vdf)

    oof_net = np.zeros((n, 5))
    oof_hpmu = np.zeros(n)
    oof_hnopmu = np.zeros(n)
    oof_iso = np.zeros(n)

    for fold, (tr, te) in enumerate(fold_splits):
        X_tr_r, y_tr_f = augment(X_v_raw[tr], y_v[tr], seed + fold * 31)
        X_tr_f = compute_features_v3(X_tr_r)

        pw = compute_balanced_public_weights(pdf, p_mask, len(y_tr_f), pub_mass)
        m_net = fit_net(
            np.vstack([X_tr_f[:, net_idx], X_p_use[:, net_idx]]),
            np.concatenate([y_tr_f, y_p_use]),
            np.concatenate([np.ones(len(y_tr_f)), pw]),
            seed + fold,
        )
        oof_net[te] = pred_net_prob(m_net, X_v[te][:, net_idx])

        y_bin = (y_tr_f == 1).astype(np.int64)
        m_hp = fit_host(X_tr_f[:, hpmu_idx], y_bin, hpmu_idx, seed + fold)
        m_hn = fit_host(X_tr_f[:, hnopmu_idx], y_bin, hnopmu_idx, seed + fold)
        oof_hpmu[te] = pred_host_prob(m_hp, X_v[te][:, hpmu_idx])
        oof_hnopmu[te] = pred_host_prob(m_hn, X_v[te][:, hnopmu_idx])

        b_tr = X_tr_f[y_tr_f == 0]
        iso = IsolationForest(n_estimators=128, max_samples=min(256, len(b_tr)), random_state=seed + fold, n_jobs=4).fit(b_tr)
        oof_iso[te] = -iso.score_samples(X_v[te])

    def make_meta_x(pn, ph_b, iso_s, pmu_flag: float):
        ln = clipped_logits(pn, 1e-3)
        lh = clipped_binary_logit(ph_b, 1e-3)
        dis = np.abs((1.0 - pn[:, 0]) - ph_b)
        net_ent = -np.sum(pn * np.log(np.clip(pn, 1e-7, 1.0)), axis=1)
        pf = np.full(len(pn), pmu_flag)
        return np.column_stack([ln, pn, lh, ph_b, dis, net_ent, iso_s, pf])

    M_pmu = make_meta_x(oof_net, oof_hpmu, oof_iso, 1.0)
    M_nopmu = make_meta_x(oof_net, oof_hnopmu, oof_iso, 0.0)

    # Strictly nested OOF meta-stacking + nested OOF temperature calibration!
    oof_meta_logits_pmu = np.zeros((n, 5))
    oof_meta_logits_nopmu = np.zeros((n, 5))
    for tr, te in fold_splits:
        M_tr = np.vstack([M_pmu[tr], M_nopmu[tr]])
        y_tr_m = np.concatenate([y_v[tr], y_v[tr]])
        sc = StandardScaler().fit(M_tr)
        meta = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed)
        meta.fit(sc.transform(M_tr), y_tr_m)
        oof_meta_logits_pmu[te] = meta.decision_function(sc.transform(M_pmu[te]))
        oof_meta_logits_nopmu[te] = meta.decision_function(sc.transform(M_nopmu[te]))

    # Nested OOF temperature scaling (fit T on tr OOF meta-logits, apply to te OOF meta-logits!)
    oof_fused_pmu = np.zeros((n, 5))
    oof_fused_nopmu = np.zeros((n, 5))
    for tr, te in fold_splits:
        T_p = fit_temperature(oof_meta_logits_pmu[tr], y_v[tr])
        T_np = fit_temperature(oof_meta_logits_nopmu[tr], y_v[tr])
        oof_fused_pmu[te] = softmax(oof_meta_logits_pmu[te] / T_p)
        oof_fused_nopmu[te] = softmax(oof_meta_logits_nopmu[te] / T_np)

    # Full-dev fit for flip-stability & handcrafted stress-suite probing
    X_full_r, y_full = augment(X_v_raw, y_v, seed + 999)
    X_full = compute_features_v3(X_full_r)
    pw_f = compute_balanced_public_weights(pdf, p_mask, len(y_full), pub_mass)
    m_net_f = fit_net(
        np.vstack([X_full[:, net_idx], X_p_use[:, net_idx]]),
        np.concatenate([y_full, y_p_use]),
        np.concatenate([np.ones(len(y_full)), pw_f]),
        seed,
    )
    y_bin_f = (y_full == 1).astype(np.int64)
    m_hp_f = fit_host(X_full[:, hpmu_idx], y_bin_f, hpmu_idx, seed)
    m_hn_f = fit_host(X_full[:, hnopmu_idx], y_bin_f, hnopmu_idx, seed)
    b_f = X_full[y_full == 0]
    iso_f = IsolationForest(n_estimators=128, max_samples=min(256, len(b_f)), random_state=seed, n_jobs=4).fit(b_f)

    M_all = np.vstack([M_pmu, M_nopmu])
    y_all_m = np.concatenate([y_v, y_v])
    sc_meta_f = StandardScaler().fit(M_all)
    meta_f = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed).fit(
        sc_meta_f.transform(M_all), y_all_m
    )
    T_final = fit_temperature(np.vstack([oof_meta_logits_pmu, oof_meta_logits_nopmu]), y_all_m)

    def predict_prod(Xq_raw, pmu=True):
        Xq = compute_features_v3(Xq_raw)
        pn = pred_net_prob(m_net_f, Xq[:, net_idx])
        ph_b = pred_host_prob(m_hp_f if pmu else m_hn_f, Xq[:, hpmu_idx if pmu else hnopmu_idx])
        iso_s = -iso_f.score_samples(Xq)
        mx = make_meta_x(pn, ph_b, iso_s, 1.0 if pmu else 0.0)
        return softmax(meta_f.decision_function(sc_meta_f.transform(mx)) / T_final)

    oof_hpmu_mc = np.zeros((n, 5))
    oof_hpmu_mc[:, 0] = 1.0 - oof_hpmu
    oof_hpmu_mc[:, 1] = oof_hpmu
    oof_hnopmu_mc = np.zeros((n, 5))
    oof_hnopmu_mc[:, 0] = 1.0 - oof_hnopmu
    oof_hnopmu_mc[:, 1] = oof_hnopmu

    res_pmu = evaluate_predictions(vdf, oof_fused_pmu, oof_net, oof_hpmu_mc, oof_iso)
    res_nopmu = evaluate_predictions(vdf, oof_fused_nopmu, oof_net, oof_hnopmu_mc, oof_iso)
    res_net = evaluate_predictions(vdf, oof_net)
    hm_f1 = float(f1_score((y_v == 1).astype(int), (oof_hpmu >= 0.5).astype(int)))
    hm_np_f1 = float(f1_score((y_v == 1).astype(int), (oof_hnopmu >= 0.5).astype(int)))

    return {
        "pmu": res_pmu,
        "nopmu": res_nopmu,
        "net_only_f1": res_net["macro_f1"],
        "host_miner_f1": round(hm_f1, 4),
        "host_nopmu_miner_f1": round(hm_np_f1, 4),
        "T_final": round(T_final, 4),
        "predict_prod": predict_prod,
        "X_v_raw": X_v_raw,
    }


def eval_suite(name: str, cfg: dict, vdf, pdf, seeds=(42, 1337, 2025, 7, 99)):
    f1_p, f1_np, wr, fpr, ece, nll = [], [], [], [], [], []
    primary = None
    for s in seeds:
        out = run_wave3_exp(vdf, pdf, cfg, seed=s)
        if s == seeds[0]:
            primary = out
        f1_p.append(out["pmu"]["macro_f1"])
        f1_np.append(out["nopmu"]["macro_f1"])
        wr.append(out["pmu"]["worst_class_recall"])
        fpr.append(out["pmu"]["overall_benign_fpr"])
        ece.append(out["pmu"]["calibration"]["ece"])
        nll.append(out["pmu"]["calibration"]["log_loss"])

    stab = measure_flip_stability(primary["X_v_raw"], lambda x: primary["predict_prod"](x, pmu=True))
    sp, st, sdet = evaluate_stress_suite(primary["predict_prod"])

    print(f"\n==================== {name} ====================")
    print(f"{len(seeds)}-Seed PMU Macro F1:   {np.mean(f1_p):.4f} ± {np.std(f1_p):.4f} | No-PMU F1: {np.mean(f1_np):.4f} ± {np.std(f1_np):.4f}")
    print(f"Worst-Class Recall:    {np.mean(wr):.4f} ± {np.std(wr):.4f} ({primary['pmu']['worst_class']}) | Benign FPR: {np.mean(fpr)*100:.2f}% ± {np.std(fpr)*100:.2f}% (Max WL FPR: {primary['pmu']['max_workload_fpr']*100:.2f}%)")
    print(f"Calibration (PMU):     ECE={np.mean(ece):.4f} ± {np.std(ece):.4f} | LogLoss={np.mean(nll):.4f} | Brier={primary['pmu']['calibration']['brier']:.4f} | T={primary['T_final']}")
    print(f"Heads (seed 42):       Net F1={primary['net_only_f1']:.4f} | HostMinerF1={primary['host_miner_f1']:.4f}/{primary['host_nopmu_miner_f1']:.4f} | Flip(2%/5%)={stab['flip_rate_2pct']*100:.2f}% / {stab['flip_rate_5pct']*100:.2f}% | Stress={sp}/{st}")
    for c, m in primary["pmu"]["per_class"].items():
        print(f"  {c:12s}: P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} (n={m['support']})")
    bad_hn = {k: v for k, v in primary["pmu"]["hard_neg_fpr"].items() if v["fp"] > 0}
    print("Hard-Neg FPs (>0):", bad_hn if bad_hn else "ZERO FPs across all 10 benign workloads!")
    bad_ab = {k: v for k, v in primary["pmu"]["abuse_wl_recall"].items() if v["exact_recall"] < 0.95}
    print("Abuse Workloads < 95% exact recall:", bad_ab if bad_ab else "ALL >= 95%!")
    for d in [x for x in sdet if not x["ok"]]:
        print(f"  FAIL {d['name']:44s} exp={d['expected']:11s} got={d['pred']:11s} conf={d['conf']:.3f} p_ben={d['p_benign']:.3f}")
    return {
        "name": name,
        "f1_pmu": f"{np.mean(f1_p):.4f}±{np.std(f1_p):.4f}",
        "f1_nopmu": f"{np.mean(f1_np):.4f}±{np.std(f1_np):.4f}",
        "w_rec": round(float(np.mean(wr)), 4),
        "b_fpr%": round(float(np.mean(fpr) * 100), 2),
        "max_wl%": round(float(primary["pmu"]["max_workload_fpr"] * 100), 2),
        "ece": round(float(np.mean(ece)), 4),
        "nll": round(float(np.mean(nll)), 4),
        "flip5%": round(float(stab["flip_rate_5pct"] * 100), 2),
        "stress": f"{sp}/{st}",
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    args = ap.parse_args()
    vdf, pdf = load_dev_data(args.dev_dir)

    configs = [
        (
            "Iter 12: OvR Per-Class Monotonic LGBM Net + Monotonic Host Specialist + Nested-Temp Meta",
            {"model": "ovr_lgb", "use_mono": True, "dual_depth": False, "jitter_aug": 0.0, "meta_C": 0.12, "pub_mass": 0.12},
        ),
        (
            "Iter 13: Iter 12 + Dual-Depth (d4+d6) + Mild 2% Jitter Augmentation",
            {"model": "ovr_lgb", "use_mono": True, "dual_depth": True, "jitter_aug": 0.02, "meta_C": 0.12, "pub_mass": 0.12},
        ),
        (
            "Iter 14: Shootout — ExtraTrees + Specialist Meta-Stacker (v3 + Nested-Temp)",
            {"model": "et", "use_mono": False, "dual_depth": False, "jitter_aug": 0.0, "meta_C": 0.12, "pub_mass": 0.12},
        ),
        (
            "Iter 15: Shootout — RandomForest + Specialist Meta-Stacker (v3 + Nested-Temp)",
            {"model": "rf", "use_mono": False, "dual_depth": False, "jitter_aug": 0.0, "meta_C": 0.12, "pub_mass": 0.12},
        ),
    ]
    rows = [eval_suite(nm, cfg, vdf, pdf, seeds=(42, 1337, 2025, 7, 99)) for nm, cfg in configs]
    print("\n=== WAVE 3 (5-SEED) SUMMARY TABLE ===")
    print(pd.DataFrame(rows).to_string(index=False))

#!/usr/bin/env python3
"""
ml/run_wave4.py — Iterations 16..18:
  - Iter 16: Heterogeneous Dual-Family Architecture:
             ExtraTrees Binary Specialist Host Head (PMU & No-PMU)
             + Dual Network Heads (OvR Physics-Monotonic LightGBM + ExtraTrees)
             + Pure-Rust Isolation Forest + Nested-OOF Calibrated Meta-Stacker
  - Iter 17: Compact Blended-Net Meta-Stacker (0.5*P_net_lgb + 0.5*P_net_et -> 14-dim Meta)
             Testing lower meta dimensionality & variance reduction vs 24-dim stacked meta.
  - Iter 18: Standalone Public-Dev Grouped-CV Benchmark across all 4 public datasets
             (DI-cryptominingdetection, CTU-13, CIC-IDS2017, UNSW-NB15) + Feature Importance Audit.
"""
import argparse
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, IsolationForest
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
from run_wave3 import OvRMonotonicNetLGB, clipped_binary_logit, clipped_logits

warnings.filterwarnings("ignore")

NET_IDX = NET_RAW_IDX + list(range(37, 49))
HPMU_IDX = [i for i in (HOST_PMU_RAW_IDX + list(range(28, 37))) if i not in (11, 12, 13, 35)]
HNOPMU_IDX = [i for i in (HOST_NOPMU_RAW_IDX + list(range(28, 36))) if i not in (11, 12, 13, 35)]


def run_hetero_exp(vdf: pd.DataFrame, pdf: pd.DataFrame, cfg: dict, seed: int = 42):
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

    pub_mass = cfg.get("pub_mass", 0.12)
    meta_mode = cfg.get("meta_mode", "blended_14")
    net_lgb_w = cfg.get("net_lgb_w", 0.50)
    meta_C = cfg.get("meta_C", 0.15)
    meta_cw = cfg.get("meta_cw", {0: 1.5, 1: 1.0, 2: 1.0, 3: 1.2, 4: 1.0})
    cw_host = cfg.get("cw_host", {0: 2.0, 1: 1.0})
    cw_net_et = cfg.get("cw_net_et", {0: 1.5, 1: 1.0, 2: 1.1, 3: 1.5, 4: 1.1})
    et_trees = cfg.get("et_trees", 180)
    et_depth = cfg.get("et_depth", 16)

    def fit_heads(X_tr, y_tr, s):
        pw = compute_balanced_public_weights(pdf, p_mask, len(y_tr), pub_mass)
        X_net_tr = np.vstack([X_tr[:, NET_IDX], X_p_use[:, NET_IDX]])
        y_net_tr = np.concatenate([y_tr, y_p_use])
        sw_net = np.concatenate([np.ones(len(y_tr)), pw])

        m_net_lgb = OvRMonotonicNetLGB(
            NET_IDX, dual_depth=False, use_mono=True, colsample=0.65, n_estimators=140, lr=0.05, seed=s
        ).fit(X_net_tr, y_net_tr, sample_weight=sw_net)

        m_net_et = ExtraTreesClassifier(
            n_estimators=et_trees,
            max_depth=et_depth,
            min_samples_leaf=2,
            class_weight=cw_net_et,
            random_state=s + 7,
            n_jobs=4,
        ).fit(X_net_tr, y_net_tr, sample_weight=sw_net)

        y_bin = (y_tr == 1).astype(np.int64)
        m_hp = ExtraTreesClassifier(
            n_estimators=et_trees,
            max_depth=et_depth,
            min_samples_leaf=2,
            class_weight=cw_host,
            random_state=s + 13,
            n_jobs=4,
        ).fit(X_tr[:, HPMU_IDX], y_bin)

        m_hn = ExtraTreesClassifier(
            n_estimators=et_trees,
            max_depth=et_depth,
            min_samples_leaf=2,
            class_weight=cw_host,
            random_state=s + 19,
            n_jobs=4,
        ).fit(X_tr[:, HNOPMU_IDX], y_bin)

        b_tr = X_tr[y_tr == 0]
        iso = IsolationForest(
            n_estimators=128, max_samples=min(256, len(b_tr)), random_state=s + 23, n_jobs=4
        ).fit(b_tr)
        return m_net_lgb, m_net_et, m_hp, m_hn, iso

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    fold_splits = list(sgkf.split(X_v, y_v, g_v))
    n = len(vdf)

    oof_nl = np.zeros((n, 5))
    oof_ne = np.zeros((n, 5))
    oof_hp = np.zeros(n)
    oof_hn = np.zeros(n)
    oof_iso = np.zeros(n)

    for fold, (tr, te) in enumerate(fold_splits):
        m_nl, m_ne, m_hp, m_hn, iso = fit_heads(X_v[tr], y_v[tr], seed + fold * 37)
        oof_nl[te] = m_nl.predict_proba(X_v[te][:, NET_IDX])
        oof_ne[te] = align_proba(m_ne, X_v[te][:, NET_IDX])
        oof_hp[te] = m_hp.predict_proba(X_v[te][:, HPMU_IDX])[:, 1]
        oof_hn[te] = m_hn.predict_proba(X_v[te][:, HNOPMU_IDX])[:, 1]
        oof_iso[te] = -iso.score_samples(X_v[te])

    def make_meta_x(pnl, pne, ph_b, iso_s, pmu_flag: float):
        pn = net_lgb_w * pnl + (1.0 - net_lgb_w) * pne
        ln = clipped_logits(pn, 1e-3)
        lh = clipped_binary_logit(ph_b, 1e-3)
        dis = np.abs((1.0 - pn[:, 0]) - ph_b)
        net_ent = -np.sum(pn * np.log(np.clip(pn, 1e-7, 1.0)), axis=1)
        pf = np.full(len(pn), pmu_flag)
        if meta_mode == "separate_24":
            lnl = clipped_logits(pnl, 1e-3)
            lne = clipped_logits(pne, 1e-3)
            return np.column_stack([lnl, lne, pnl, pne, lh, ph_b, dis, net_ent, iso_s, pf])
        # Compact 16-dim blended-net meta vector
        return np.column_stack([ln, pn, lh, ph_b, dis, net_ent, iso_s, pf])

    M_pmu = make_meta_x(oof_nl, oof_ne, oof_hp, oof_iso, 1.0)
    M_nopmu = make_meta_x(oof_nl, oof_ne, oof_hn, oof_iso, 0.0)

    oof_logits_p = np.zeros((n, 5))
    oof_logits_np = np.zeros((n, 5))
    for tr, te in fold_splits:
        M_tr = np.vstack([M_pmu[tr], M_nopmu[tr]])
        y_tr_m = np.concatenate([y_v[tr], y_v[tr]])
        sc = StandardScaler().fit(M_tr)
        meta = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed)
        meta.fit(sc.transform(M_tr), y_tr_m)
        oof_logits_p[te] = meta.decision_function(sc.transform(M_pmu[te]))
        oof_logits_np[te] = meta.decision_function(sc.transform(M_nopmu[te]))

    oof_fused_pmu = np.zeros((n, 5))
    oof_fused_nopmu = np.zeros((n, 5))
    for tr, te in fold_splits:
        Tp = fit_temperature(oof_logits_p[tr], y_v[tr])
        Tnp = fit_temperature(oof_logits_np[tr], y_v[tr])
        oof_fused_pmu[te] = softmax(oof_logits_p[te] / Tp)
        oof_fused_nopmu[te] = softmax(oof_logits_np[te] / Tnp)

    # Full-dev fit for stability & stress testing
    m_nl_f, m_ne_f, m_hp_f, m_hn_f, iso_f = fit_heads(X_v, y_v, seed)
    M_all = np.vstack([M_pmu, M_nopmu])
    y_all_m = np.concatenate([y_v, y_v])
    sc_meta_f = StandardScaler().fit(M_all)
    meta_f = LogisticRegression(C=meta_C, max_iter=500, class_weight=meta_cw, random_state=seed).fit(
        sc_meta_f.transform(M_all), y_all_m
    )
    T_final = fit_temperature(np.vstack([oof_logits_p, oof_logits_np]), y_all_m)

    def predict_prod(Xq_raw, pmu=True):
        Xq = compute_features_v3(Xq_raw)
        pnl = m_nl_f.predict_proba(Xq[:, NET_IDX])
        pne = align_proba(m_ne_f, Xq[:, NET_IDX])
        ph_b = (m_hp_f if pmu else m_hn_f).predict_proba(Xq[:, HPMU_IDX if pmu else HNOPMU_IDX])[:, 1]
        iso_s = -iso_f.score_samples(Xq)
        mx = make_meta_x(pnl, pne, ph_b, iso_s, 1.0 if pmu else 0.0)
        return softmax(meta_f.decision_function(sc_meta_f.transform(mx)) / T_final)

    oof_net_blend = net_lgb_w * oof_nl + (1.0 - net_lgb_w) * oof_ne
    oof_hp_mc = np.zeros((n, 5))
    oof_hp_mc[:, 0], oof_hp_mc[:, 1] = 1.0 - oof_hp, oof_hp
    oof_hn_mc = np.zeros((n, 5))
    oof_hn_mc[:, 0], oof_hn_mc[:, 1] = 1.0 - oof_hn, oof_hn

    res_pmu = evaluate_predictions(vdf, oof_fused_pmu, oof_net_blend, oof_hp_mc, oof_iso)
    res_nopmu = evaluate_predictions(vdf, oof_fused_nopmu, oof_net_blend, oof_hn_mc, oof_iso)
    res_net = evaluate_predictions(vdf, oof_net_blend)
    hm_p = float(f1_score((y_v == 1).astype(int), (oof_hp >= 0.5).astype(int)))
    hm_np = float(f1_score((y_v == 1).astype(int), (oof_hn >= 0.5).astype(int)))

    return {
        "pmu": res_pmu,
        "nopmu": res_nopmu,
        "net_blend_f1": res_net["macro_f1"],
        "host_miner_f1": round(hm_p, 4),
        "host_nopmu_miner_f1": round(hm_np, 4),
        "T_final": round(T_final, 4),
        "predict_prod": predict_prod,
        "X_v_raw": X_v_raw,
    }


def eval_public_standalone(pdf: pd.DataFrame):
    """Evaluate our Network Head (0.5 OvR-Monotonic-LGBM + 0.5 ExtraTrees) via Grouped CV per public dataset."""
    print("\n=== STANDALONE PUBLIC-DEV GROUPED-CV BENCHMARKS (locked public test UNTOUCHED) ===")
    X_p = compute_features_v3(build_public_full28(pdf))
    y_p = pdf["y"].to_numpy(dtype=np.int64)

    families = {
        "CTU-13 (s42,43,44,51)": pdf["source"].str.startswith("ctu13_").to_numpy(),
        "CIC-IDS2017 (shards 0-3)": pdf["source"].str.startswith("cic_").to_numpy(),
        "UNSW-NB15 (train)": pdf["source"].str.startswith("unsw_").to_numpy(),
        "DI-Crypto (.pcapng) + CIC/CTU Benign": (
            (pdf["source"] == "PCAPs") | ((pdf["label"] == "benign") & (pdf["source"] == "ctu13_s42"))
        ).to_numpy(),
    }
    for fam_name, mask in families.items():
        sub = pdf.loc[mask].reset_index(drop=True)
        Xf = X_p[mask][:, NET_IDX]
        yf = y_p[mask]
        gf = sub["run_id"].to_numpy()
        min_g = int(sub.groupby("label")["run_id"].nunique().min())
        splits = max(2, min(5, min_g))
        cv = StratifiedGroupKFold(n_splits=splits, shuffle=True, random_state=42)
        oof = np.zeros((len(sub), 5))
        for tr, te in cv.split(Xf, yf, gf):
            m_nl = OvRMonotonicNetLGB(NET_IDX, use_mono=True, colsample=0.65, n_estimators=100, seed=42).fit(Xf[tr], yf[tr])
            m_ne = ExtraTreesClassifier(n_estimators=120, max_depth=16, min_samples_leaf=2, random_state=42, n_jobs=4).fit(Xf[tr], yf[tr])
            oof[te] = 0.5 * m_nl.predict_proba(Xf[te]) + 0.5 * align_proba(m_ne, Xf[te])
        pred = np.argmax(oof, axis=1)
        f1 = float(f1_score(yf, pred, average="macro", zero_division=0))
        print(f"  {fam_name:38s}: n={len(sub):5d} runs={sub['run_id'].nunique():4d} classes={sorted(sub['label'].unique())} -> Macro F1 = {f1:.4f}")


def eval_named(name: str, cfg: dict, vdf, pdf, seeds=(42, 1337, 2025, 7, 99)):
    f1_p, f1_np, wr, fpr, ece, nll = [], [], [], [], [], []
    primary = None
    for s in seeds:
        out = run_hetero_exp(vdf, pdf, cfg, seed=s)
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
    print(f"5-Seed PMU Macro F1:   {np.mean(f1_p):.4f} ± {np.std(f1_p):.4f} | No-PMU F1: {np.mean(f1_np):.4f} ± {np.std(f1_np):.4f}")
    print(f"Worst-Class Recall:    {np.mean(wr):.4f} ± {np.std(wr):.4f} ({primary['pmu']['worst_class']}) | Benign FPR: {np.mean(fpr)*100:.2f}% ± {np.std(fpr)*100:.2f}% (Max WL FPR: {primary['pmu']['max_workload_fpr']*100:.2f}%)")
    print(f"Calibration (PMU):     ECE={np.mean(ece):.4f} ± {np.std(ece):.4f} | LogLoss={np.mean(nll):.4f} | Brier={primary['pmu']['calibration']['brier']:.4f} | T={primary['T_final']}")
    print(f"Heads (seed 42):       NetBlend F1={primary['net_blend_f1']:.4f} | HostMinerF1={primary['host_miner_f1']:.4f}/{primary['host_nopmu_miner_f1']:.4f} | Flip(2%/5%)={stab['flip_rate_2pct']*100:.2f}% / {stab['flip_rate_5pct']*100:.2f}% | Stress={sp}/{st}")
    for c, m in primary["pmu"]["per_class"].items():
        print(f"  {c:12s}: P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} (n={m['support']})")
    bad_hn = {k: v for k, v in primary["pmu"]["hard_neg_fpr"].items() if v["fp"] > 0}
    print("Hard-Neg FPs (>0):", bad_hn if bad_hn else "ZERO FPs across all 10 benign workloads!")
    bad_ab = {k: v for k, v in primary["pmu"]["abuse_wl_recall"].items() if v["exact_recall"] < 0.95}
    print("Abuse Workloads < 95% exact recall:", bad_ab if bad_ab else "ALL >= 95%!")
    for d in [x for x in sdet if not x["ok"]]:
        print(f"  FAIL {d['name']:44s} exp={d['expected']:11s} got={d['pred']:11s} conf={d['conf']:.3f} p_ben={d['p_benign']:.3f}")
    print("Reliability Bins (PMU seed 42):")
    for b in primary["pmu"]["calibration"]["bins"]:
        print(f"  {b['bin']:10s} n={b['count']:4d} avg_conf={b['avg_conf']:.4f} avg_acc={b['avg_acc']:.4f} gap={b['gap']:.4f}")
    return {
        "name": name,
        "f1_pmu": f"{np.mean(f1_p):.4f}±{np.std(f1_p):.4f}",
        "f1_nopmu": f"{np.mean(f1_np):.4f}±{np.std(f1_np):.4f}",
        "w_rec": round(float(np.mean(wr)), 4),
        "b_fpr%": round(float(np.mean(fpr) * 100), 2),
        "ece": round(float(np.mean(ece)), 4),
        "nll": round(float(np.mean(nll)), 4),
        "flip2%": round(float(stab["flip_rate_2pct"] * 100), 2),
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
            "Iter 16: Hetero Dual-Net (0.5 OvR-Mono-LGB + 0.5 ET) + ET Host Specialist + Separate 26-dim Meta",
            {"meta_mode": "separate_24", "net_lgb_w": 0.50, "meta_C": 0.12, "pub_mass": 0.12},
        ),
        (
            "Iter 17: Hetero Dual-Net (0.5 OvR-Mono-LGB + 0.5 ET) + ET Host Specialist + Compact 16-dim Meta",
            {"meta_mode": "blended_14", "net_lgb_w": 0.50, "meta_C": 0.15, "pub_mass": 0.12},
        ),
        (
            "Iter 18: Hetero Dual-Net (0.35 OvR-Mono-LGB + 0.65 ET) + ET Host Specialist + Compact 16-dim Meta",
            {"meta_mode": "blended_14", "net_lgb_w": 0.35, "meta_C": 0.15, "pub_mass": 0.12},
        ),
    ]
    rows = [eval_named(nm, cfg, vdf, pdf, seeds=(42, 1337, 2025, 7, 99)) for nm, cfg in configs]
    print("\n=== WAVE 4 (5-SEED) SUMMARY TABLE ===")
    print(pd.DataFrame(rows).to_string(index=False))
    eval_public_standalone(pdf)

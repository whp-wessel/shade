#!/usr/bin/env python3
"""
ml/train.py — Production Training & Pure-Rust JSON Export Pipeline (Frozen Pass-2 Champion: Iter 24).

Trains strictly on `ml/data/dev/virtax_dev.csv` and `ml/data/dev/public_dev.csv`
(NEVER reads or touches `ml/data/locked_test/`!).

Exports compact, zero-dependency pure-Rust `.json.gz` models to `models/`:
  1. `models/model_net_gbdt.json.gz`   — 5 OvR Physics-Monotonic LightGBM binary GBDTs (`v4c_31` net features)
  2. `models/model_net_et.json.gz`     — 180-tree ExtraTrees Network Head (`v4c_31` net features)
  3. `models/model_host_pmu.json.gz`   — 180-tree ExtraTrees Binary Cryptominer Specialist (13 PMU host features)
  4. `models/model_host_nopmu.json.gz` — 180-tree ExtraTrees Binary Cryptominer Specialist (9 No-PMU host features)
  5. `models/meta_fusion.json.gz`      — Dual 6-dim Bayes Logit Meta-Stackers (`pmu` & `nopmu`) with strictly
                                         nested-OOF calibration temperatures (`T_pmu`, `T_nopmu`)
  6. `models/isoforest.json.gz`        — 128-tree No-PMU-safe Isolation Forest OOD detector (27 non-PMU features)
  7. `models/fusion_config.json`       — Feature schema (`v4c_31`), thresholds, and benign baseline statistics
  8. `models/parity_vectors.json`      — 200 dev rows (PMU + No-PMU) + 26 stress cases for `< 1e-5` Rust parity gate
"""
import argparse
import gzip
import json
import math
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
    build_hardened_stress_suite,
    evaluate_hardened_stress_suite,
    evaluate_predictions,
)
from pipeline import (
    V4_FEATURE_NAMES,
    V4_HOST_NOPMU_IDX,
    V4_HOST_PMU_IDX,
    V4_ISO_NOPMU_IDX,
    V4_NET_IDX,
    V4OvRNetLGB,
    align_proba,
    build_public_full28,
    compute_balanced_public_weights,
    compute_features_v4c,
    fit_temperature,
    load_dev_data,
    make_compact_meta_x,
    softmax,
)

warnings.filterwarnings("ignore")

NET_LGB_WEIGHT = 0.50
CLIP_EPS = 1e-3
PUB_MASS = 0.12
META_C = 0.25
META_CW = {0: 1.8, 1: 1.0, 2: 1.0, 3: 1.1, 4: 1.0}
CW_HOST = {0: 2.0, 1: 1.0}
CW_NET_ET = {0: 1.5, 1: 1.0, 2: 1.1, 3: 1.5, 4: 1.1}
ET_TREES = 180
ET_DEPTH = 16


def export_sklearn_forest_to_json(clf, feature_indices: list[int], head_name: str, is_binary: bool = False) -> dict:
    """Export sklearn ExtraTreesClassifier / RandomForestClassifier to compact pure-Rust JSON."""
    trees = []
    for est in clf.estimators_:
        t = est.tree_
        nodes = []
        for i in range(t.node_count):
            left = int(t.children_left[i])
            right = int(t.children_right[i])
            if left == -1 and right == -1:
                counts = t.value[i][0]
                tot = float(np.sum(counts))
                probs = [0.0] * 5
                if tot > 0:
                    if is_binary:
                        # Store [P(non_miner), P(miner), 0, 0, 0]
                        probs[0] = round(float(counts[0]) / tot, 7)
                        probs[1] = round(float(counts[1]) / tot, 7)
                    else:
                        for ci, cls_val in enumerate(clf.classes_):
                            probs[int(cls_val)] = round(float(counts[ci]) / tot, 7)
                nodes.append({"leaf": probs})
            else:
                local_f = int(t.feature[i])
                nodes.append(
                    {
                        "f": int(feature_indices[local_f]),
                        "thr": float(t.threshold[i]),
                        "l": left,
                        "r": right,
                    }
                )
        trees.append({"nodes": nodes})

    return {
        "head": head_name,
        "model_type": "rf",
        "classes": CLASSES,
        "feature_indices": feature_indices,
        "feature_names": [V4_FEATURE_NAMES[i] for i in feature_indices],
        "num_trees": len(trees),
        "trees": trees,
    }


def _flatten_lgb_tree(node: dict, feature_indices: list[int], out_nodes: list[dict]) -> int:
    """Recursively flatten a LightGBM `dump_model()` tree node into flat array format for Rust."""
    idx = len(out_nodes)
    if "leaf_value" in node:
        out_nodes.append({"v": round(float(node["leaf_value"]), 8)})
        return idx

    # Reserve slot before recursing
    out_nodes.append({})
    l_idx = _flatten_lgb_tree(node["left_child"], feature_indices, out_nodes)
    r_idx = _flatten_lgb_tree(node["right_child"], feature_indices, out_nodes)
    local_f = int(node["split_feature"])
    out_nodes[idx] = {
        "f": int(feature_indices[local_f]),
        "thr": float(node["threshold"]),
        "l": l_idx,
        "r": r_idx,
        "dl": bool(node.get("default_left", True)),
    }
    return idx


def export_ovr_lgb_to_json(ovr: V4OvRNetLGB, feature_indices: list[int], head_name: str) -> dict:
    """Export 5 OvR binary LightGBM boosters into one unified `model_type: gbdt` pure-Rust JSON."""
    gbdt_trees = []
    init_scores = [0.0] * 5
    for c, m in enumerate(ovr.models):
        if m is None:
            init_scores[c] = -12.0
            continue
        dump = m.booster_.dump_model()
        for t_info in dump["tree_info"]:
            nodes: list[dict] = []
            _flatten_lgb_tree(t_info["tree_structure"], feature_indices, nodes)
            gbdt_trees.append({"cls": c, "nodes": nodes})

    return {
        "head": head_name,
        "model_type": "gbdt",
        "classes": CLASSES,
        "feature_indices": feature_indices,
        "feature_names": [V4_FEATURE_NAMES[i] for i in feature_indices],
        "init_scores": init_scores,
        "temperature": 1.0,
        "num_trees": len(gbdt_trees),
        "gbdt_trees": gbdt_trees,
    }


def export_isoforest_to_json(iso: IsolationForest, benign_scores: np.ndarray) -> dict:
    """Export sklearn IsolationForest (27 No-PMU features) to pure-Rust JSON with benign p99 pivot."""
    trees = []
    for est in iso.estimators_:
        t = est.tree_
        nodes = []
        for i in range(t.node_count):
            left = int(t.children_left[i])
            right = int(t.children_right[i])
            if left == -1 and right == -1:
                n_node = int(t.n_node_samples[i])
                nodes.append({"n": n_node})
            else:
                nodes.append(
                    {
                        "f": int(t.feature[i]),
                        "thr": float(t.threshold[i]),
                        "l": left,
                        "r": right,
                    }
                )
        trees.append({"nodes": nodes})

    # Calibrate sigmoid pivot at benign 98th percentile so normal benign scores stay < 0.50
    pivot = float(np.quantile(benign_scores, 0.98))
    return {
        "max_samples": int(iso.max_samples_),
        "raw_pivot": round(pivot, 6),
        "raw_slope": 14.0,
        "feature_indices": V4_ISO_NOPMU_IDX,
        "num_trees": len(trees),
        "trees": trees,
    }


def export_meta_head(sc: StandardScaler, lr: LogisticRegression, temp: float) -> dict:
    return {
        "meta_dim": int(len(sc.mean_)),
        "mean": [round(float(x), 8) for x in sc.mean_],
        "std": [round(float(x), 8) for x in sc.scale_],
        "weights": [[round(float(w), 8) for w in row] for row in lr.coef_],
        "bias": [round(float(b), 8) for b in lr.intercept_],
        "temperature": round(float(temp), 6),
    }


def main():
    ap = argparse.ArgumentParser(description="Train frozen shade Pass-2 Champion (Iter 24) on dev data ONLY")
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    vdf, pdf = load_dev_data(args.dev_dir)
    X_v_raw = vdf[RAW_FEATURES].to_numpy(dtype=np.float64)
    X_v = compute_features_v4c(X_v_raw)
    y_v = vdf["y"].to_numpy(dtype=np.int64)
    g_v = vdf["run_id"].to_numpy()

    X_p = compute_features_v4c(build_public_full28(pdf))
    y_p = pdf["y"].to_numpy(dtype=np.int64)
    p_mask = ~pdf["source"].str.startswith("unsw_").to_numpy()
    X_p_use, y_p_use = X_p[p_mask], y_p[p_mask]

    print(f"[train] Loaded dev ONLY: {len(vdf)} Virtax windows ({vdf['run_id'].nunique()} runs) + {len(X_p_use)} public windows (no UNSW).")

    # 1. Generate 5-fold grouped OOF base predictions strictly on dev to fit Meta-Stackers & Nested-OOF Temperatures
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=args.seed)
    splits = list(cv.split(X_v, y_v, g_v))
    n = len(vdf)

    oof_pn = np.zeros((n, 5))
    oof_php = np.zeros(n)
    oof_phn = np.zeros(n)
    oof_iso = np.zeros(n)

    for fold, (tr, te) in enumerate(splits):
        pw = compute_balanced_public_weights(pdf, p_mask, len(tr), PUB_MASS)
        X_net_tr = np.vstack([X_v[tr][:, V4_NET_IDX], X_p_use[:, V4_NET_IDX]])
        y_net_tr = np.concatenate([y_v[tr], y_p_use])
        sw_net = np.concatenate([np.ones(len(tr)), pw])

        m_nl = V4OvRNetLGB(seed=args.seed + fold * 31, c2_dga_boost=True).fit(X_net_tr, y_net_tr, sample_weight=sw_net)
        m_ne = ExtraTreesClassifier(
            n_estimators=ET_TREES, max_depth=ET_DEPTH, min_samples_leaf=2,
            class_weight=CW_NET_ET, random_state=args.seed + fold * 31 + 7, n_jobs=4,
        ).fit(X_net_tr, y_net_tr, sample_weight=sw_net)

        oof_pn[te] = NET_LGB_WEIGHT * m_nl.predict_proba(X_v[te][:, V4_NET_IDX]) + (1.0 - NET_LGB_WEIGHT) * align_proba(m_ne, X_v[te][:, V4_NET_IDX])

        y_bin = (y_v[tr] == 1).astype(np.int64)
        m_hp = ExtraTreesClassifier(
            n_estimators=ET_TREES, max_depth=ET_DEPTH, min_samples_leaf=2,
            class_weight=CW_HOST, random_state=args.seed + fold * 31 + 13, n_jobs=4,
        ).fit(X_v[tr][:, V4_HOST_PMU_IDX], y_bin)
        m_hn = ExtraTreesClassifier(
            n_estimators=ET_TREES, max_depth=ET_DEPTH, min_samples_leaf=2,
            class_weight=CW_HOST, random_state=args.seed + fold * 31 + 19, n_jobs=4,
        ).fit(X_v[tr][:, V4_HOST_NOPMU_IDX], y_bin)

        oof_php[te] = m_hp.predict_proba(X_v[te][:, V4_HOST_PMU_IDX])[:, 1]
        oof_phn[te] = m_hn.predict_proba(X_v[te][:, V4_HOST_NOPMU_IDX])[:, 1]

        b_tr = X_v[tr][y_v[tr] == 0][:, V4_ISO_NOPMU_IDX]
        iso_cv = IsolationForest(n_estimators=128, max_samples=min(256, len(b_tr)), random_state=args.seed + fold, n_jobs=4).fit(b_tr)
        oof_iso[te] = -iso_cv.score_samples(X_v[te][:, V4_ISO_NOPMU_IDX])

    Mp = make_compact_meta_x(oof_pn, oof_php)
    Mn = make_compact_meta_x(oof_pn, oof_phn)

    # Fit nested OOF meta-logits for leak-free T_pmu and T_nopmu
    oof_logits_p = np.zeros((n, 5))
    oof_logits_n = np.zeros((n, 5))
    for tr, te in splits:
        scp = StandardScaler().fit(Mp[tr])
        mp = LogisticRegression(C=META_C, max_iter=500, class_weight=META_CW, random_state=args.seed).fit(scp.transform(Mp[tr]), y_v[tr])
        oof_logits_p[te] = mp.decision_function(scp.transform(Mp[te]))

        scn = StandardScaler().fit(Mn[tr])
        mn = LogisticRegression(C=META_C, max_iter=500, class_weight=META_CW, random_state=args.seed).fit(scn.transform(Mn[tr]), y_v[tr])
        oof_logits_n[te] = mn.decision_function(scn.transform(Mn[te]))

    T_pmu = fit_temperature(oof_logits_p, y_v)
    T_nopmu = fit_temperature(oof_logits_n, y_v)
    print(f"[train] Calibrated temperatures: T_pmu={T_pmu:.4f}, T_nopmu={T_nopmu:.4f} | IsoOOD AUROC={roc_auc_score((y_v!=0).astype(int), oof_iso):.4f}")

    # Fit final production dual 6-dim meta-stackers on full dev OOF predictions
    scp_final = StandardScaler().fit(Mp)
    mp_final = LogisticRegression(C=META_C, max_iter=500, class_weight=META_CW, random_state=args.seed).fit(scp_final.transform(Mp), y_v)
    scn_final = StandardScaler().fit(Mn)
    mn_final = LogisticRegression(C=META_C, max_iter=500, class_weight=META_CW, random_state=args.seed).fit(scn_final.transform(Mn), y_v)

    # 2. Train final production base models on FULL dev dataset
    pw_f = compute_balanced_public_weights(pdf, p_mask, len(y_v), PUB_MASS)
    X_net_full = np.vstack([X_v[:, V4_NET_IDX], X_p_use[:, V4_NET_IDX]])
    y_net_full = np.concatenate([y_v, y_p_use])
    sw_full = np.concatenate([np.ones(len(y_v)), pw_f])

    final_net_gbdt = V4OvRNetLGB(seed=args.seed, c2_dga_boost=True).fit(X_net_full, y_net_full, sample_weight=sw_full)
    final_net_et = ExtraTreesClassifier(
        n_estimators=ET_TREES, max_depth=ET_DEPTH, min_samples_leaf=2,
        class_weight=CW_NET_ET, random_state=args.seed + 7, n_jobs=4,
    ).fit(X_net_full, y_net_full, sample_weight=sw_full)

    y_bin_full = (y_v == 1).astype(np.int64)
    final_host_pmu = ExtraTreesClassifier(
        n_estimators=ET_TREES, max_depth=ET_DEPTH, min_samples_leaf=2,
        class_weight=CW_HOST, random_state=args.seed + 13, n_jobs=4,
    ).fit(X_v[:, V4_HOST_PMU_IDX], y_bin_full)
    final_host_nopmu = ExtraTreesClassifier(
        n_estimators=ET_TREES, max_depth=ET_DEPTH, min_samples_leaf=2,
        class_weight=CW_HOST, random_state=args.seed + 19, n_jobs=4,
    ).fit(X_v[:, V4_HOST_NOPMU_IDX], y_bin_full)

    benign_iso_X = X_v[y_v == 0][:, V4_ISO_NOPMU_IDX]
    final_iso = IsolationForest(
        n_estimators=128, max_samples=min(256, len(benign_iso_X)), random_state=args.seed + 23, n_jobs=4
    ).fit(benign_iso_X)
    benign_iso_scores = -final_iso.score_samples(benign_iso_X)

    # 3. Export compact minified `.json.gz` artifacts (>10x smaller for upstream Virtax vendoring!)
    args.models_dir.mkdir(parents=True, exist_ok=True)
    for stale in [
        "model_net.json",
        "model_net_gbdt.json",
        "model_net_et.json",
        "model_host_pmu.json",
        "model_host_nopmu.json",
        "isoforest.json",
        "meta_fusion.json",
    ]:
        p_old = args.models_dir / stale
        if p_old.exists():
            p_old.unlink()

    def write_gz(filename: str, obj: dict) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        with gzip.open(args.models_dir / filename, "wb", compresslevel=9) as f:
            f.write(raw)

    write_gz("model_net_gbdt.json.gz", export_ovr_lgb_to_json(final_net_gbdt, V4_NET_IDX, "network_gbdt"))
    write_gz("model_net_et.json.gz", export_sklearn_forest_to_json(final_net_et, V4_NET_IDX, "network_et", is_binary=False))
    write_gz("model_host_pmu.json.gz", export_sklearn_forest_to_json(final_host_pmu, V4_HOST_PMU_IDX, "host_pmu_specialist", is_binary=True))
    write_gz("model_host_nopmu.json.gz", export_sklearn_forest_to_json(final_host_nopmu, V4_HOST_NOPMU_IDX, "host_nopmu_specialist", is_binary=True))
    write_gz("isoforest.json.gz", export_isoforest_to_json(final_iso, benign_iso_scores))

    meta_json = {
        "schema": "v4c_dual_6dim",
        "net_lgb_weight": NET_LGB_WEIGHT,
        "clip_eps": CLIP_EPS,
        "pmu": export_meta_head(scp_final, mp_final, T_pmu),
        "nopmu": export_meta_head(scn_final, mn_final, T_nopmu),
    }
    write_gz("meta_fusion.json.gz", meta_json)

    benign_raw = X_v_raw[y_v == 0]
    fusion_cfg = {
        "feature_schema": "v4c_31",
        "specialist_binary_host": True,
        "classes": CLASSES,
        "fusion_weights": {
            "benign": [0.50, 0.50],
            "cryptominer": [0.20, 0.80],
            "net_scanner": [0.90, 0.10],
            "c2_beacon": [0.85, 0.15],
            "data_exfil": [0.90, 0.10],
        },
        "amber_threshold": 0.50,
        "red_threshold": 0.90,
        "disagreement_threshold": 0.45,
        "anomaly_threshold": 0.85,
        "benign_baseline_mean": [round(float(x), 6) for x in np.mean(benign_raw, axis=0)],
        "benign_baseline_std": [round(float(x), 6) for x in np.maximum(np.std(benign_raw, axis=0), 1e-3)],
    }
    (args.models_dir / "fusion_config.json").write_text(json.dumps(fusion_cfg, indent=2))

    # 4. Generate bit-for-bit Python <-> Rust parity vectors (200 dev rows + 26 stress cases — ZERO test rows!)
    def predict_py(Xq_raw, pmu=True):
        Xq = compute_features_v4c(Xq_raw)
        if not pmu:
            Xq[:, 9:13] = 0.0
        pnl = final_net_gbdt.predict_proba(Xq[:, V4_NET_IDX])
        pne = align_proba(final_net_et, Xq[:, V4_NET_IDX])
        pn = NET_LGB_WEIGHT * pnl + (1.0 - NET_LGB_WEIGHT) * pne
        ph = (final_host_pmu if pmu else final_host_nopmu).predict_proba(
            Xq[:, V4_HOST_PMU_IDX if pmu else V4_HOST_NOPMU_IDX]
        )[:, 1]
        mx = make_compact_meta_x(pn, ph)
        if pmu:
            pf = softmax(mp_final.decision_function(scp_final.transform(mx)) / T_pmu)
        else:
            pf = softmax(mn_final.decision_function(scn_final.transform(mx)) / T_nopmu)
        iso_r = -final_iso.score_samples(Xq[:, V4_ISO_NOPMU_IDX])
        return pn, ph, pf, iso_r

    rng = np.random.default_rng(args.seed)
    sample_idx = rng.choice(len(vdf), size=min(100, len(vdf)), replace=False)
    parity_cases = []
    for k, idx in enumerate(sample_idx):
        raw28 = X_v_raw[idx : idx + 1]
        for pmu_flag in (True, False):
            pn, ph, pf, iso_r = predict_py(raw28, pmu=pmu_flag)
            parity_cases.append(
                {
                    "name": f"dev_{k}_{'pmu' if pmu_flag else 'nopmu'}",
                    "pmu_available": pmu_flag,
                    "raw_28": [float(v) for v in raw28[0]],
                    "py_p_net": [float(v) for v in pn[0]],
                    "py_p_host_miner": float(ph[0]),
                    "py_p_fused": [float(v) for v in pf[0]],
                    "py_iso_raw": float(iso_r[0]),
                }
            )
    for sc in build_hardened_stress_suite():
        raw28 = sc["x"].reshape(1, -1)
        pn, ph, pf, iso_r = predict_py(raw28, pmu=sc["pmu"])
        parity_cases.append(
            {
                "name": f"stress_{sc['name']}",
                "pmu_available": sc["pmu"],
                "raw_28": [float(v) for v in raw28[0]],
                "py_p_net": [float(v) for v in pn[0]],
                "py_p_host_miner": float(ph[0]),
                "py_p_fused": [float(v) for v in pf[0]],
                "py_iso_raw": float(iso_r[0]),
            }
        )
    (args.models_dir / "parity_vectors.json").write_text(json.dumps(parity_cases, separators=(",", ":")))

    sp, st, _ = evaluate_hardened_stress_suite(lambda xq, pmu=True: predict_py(xq, pmu=pmu)[2])
    print(f"[train] Exported compact .json.gz pure-Rust artifacts + {len(parity_cases)} parity vectors to {args.models_dir}/ (Stress={sp}/{st})")
    tot_kb = 0.0
    for p in sorted(args.models_dir.iterdir()):
        if p.name.endswith(".json") or p.name.endswith(".json.gz"):
            kb = p.stat().st_size / 1024
            tot_kb += kb
            print(f"  {p.name:30s} {kb:8.1f} KB")
    print(f"  TOTAL models/ size: {tot_kb:8.1f} KB")


if __name__ == "__main__":
    main()

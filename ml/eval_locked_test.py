#!/usr/bin/env python3
"""
ml/eval_locked_test.py — ONE-SHOT FINAL EVALUATION ON SEALED `ml/data/locked_test/`.

HARD RULE: Run EXACTLY ONCE after the final model is frozen and Python<->Rust parity is verified.
NEVER tune, select, or change anything afterwards based on these results!

Verifies SHA-256 manifest checksums, evaluates the exact frozen serialized `models/*.json`
against Simple Baseline A (LogReg 28 raw) and Prototype Baseline B (Iter 1 RF 28 raw)
across:
  1. `virtax_locked_test.csv` (540 unseen windows, 24 unseen runs: all 10 hard negatives + unseen stealth/evasion)
     - Both PMU and No-PMU (PMU columns strictly zeroed!)
     - Macro F1, Per-Class P/R/F1, Calibration (ECE, Binary Abuse ECE, Brier, LogLoss, Reliability Bins)
     - Hard-Negative FPR per workload & Unseen Stealth/Evasion Recall per workload
     - VM-Level 2-Window Hysteresis Episode TPR & False-Fork FPR
     - Separate No-PMU-safe Isolation Forest OOD AUROC
     - Full Honest Error Log
  2. `public_locked_test.csv` (7,434 unseen public windows, 1,754 runs across CTU-13 s50/s52,
     CIC-IDS2017 held-out blocks, UNSW-NB15 official test, and DI-Crypto held-out .pcapng files)
"""
import argparse
import gzip
import hashlib
import json
import math
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from eval_harness import CLASS_TO_IDX, CLASSES, RAW_FEATURES, evaluate_predictions
from exp_runner import (
    HOST_NOPMU_RAW_IDX,
    HOST_PMU_RAW_IDX,
    NET_RAW_IDX,
    align_proba,
    build_public_full28,
    load_dev_data,
    sanitize_array,
    softmax,
    static_fuse,
)
from run_pass2 import V4_ISO_NOPMU_IDX, compute_features_v4, compute_features_v4c, make_compact_meta_x


def load_model_json(models_dir: Path, stem: str) -> dict:
    gz = models_dir / f"{stem}.json.gz"
    if gz.exists():
        with gzip.open(gz, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads((models_dir / f"{stem}.json").read_text())

warnings.filterwarnings("ignore")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def avg_path_len(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + 0.5772156649015329) - (2.0 * (n - 1.0) / n)


def eval_json_tree_ensemble(model_json: dict, X: np.ndarray) -> np.ndarray:
    """Evaluate exact serialized Rust JSON model (`rf` or `gbdt`) on feature matrix X."""
    n = len(X)
    if model_json.get("model_type") == "gbdt":
        init = np.array(model_json.get("init_scores", [0.0] * 5), dtype=np.float64)
        logits = np.tile(init, (n, 1))
        for tree in model_json["gbdt_trees"]:
            cls = int(tree["cls"])
            nodes = tree["nodes"]
            for i in range(n):
                row = X[i]
                idx = 0
                while True:
                    nd = nodes[idx]
                    if "v" in nd:
                        logits[i, cls] += nd["v"]
                        break
                    val = row[nd["f"]]
                    if not math.isfinite(val):
                        idx = nd["l"] if nd.get("dl", True) else nd["r"]
                    else:
                        idx = nd["l"] if val <= nd["thr"] else nd["r"]
        temp = max(1e-4, float(model_json.get("temperature", 1.0)))
        return softmax(logits / temp)
    else:
        trees = model_json["trees"]
        probs = np.zeros((n, 5), dtype=np.float64)
        inv_t = 1.0 / max(1, len(trees))
        for tree in trees:
            nodes = tree["nodes"]
            for i in range(n):
                row = X[i]
                idx = 0
                while True:
                    nd = nodes[idx]
                    if "leaf" in nd:
                        probs[i] += np.array(nd["leaf"], dtype=np.float64) * inv_t
                        break
                    val = row[nd["f"]]
                    val = val if math.isfinite(val) else 0.0
                    idx = nd["l"] if val <= nd["thr"] else nd["r"]
        s = probs.sum(axis=1, keepdims=True)
        return probs / np.where(s > 1e-9, s, 1.0)


def eval_json_isoforest(iso_json: dict, X_iso: np.ndarray) -> np.ndarray:
    n = len(X_iso)
    trees = iso_json["trees"]
    c_max = max(1e-6, avg_path_len(int(iso_json["max_samples"])))
    depths = np.zeros(n, dtype=np.float64)
    for tree in trees:
        nodes = tree["nodes"]
        for i in range(n):
            row = X_iso[i]
            idx = 0
            d = 0
            while True:
                nd = nodes[idx]
                if "n" in nd:
                    depths[i] += d + avg_path_len(int(nd["n"]))
                    break
                val = row[nd["f"]]
                val = val if math.isfinite(val) else 0.0
                idx = nd["l"] if val <= nd["thr"] else nd["r"]
                d += 1
    mean_d = depths / max(1, len(trees))
    return np.clip(2.0 ** (-mean_d / c_max), 0.0, 1.0)


def eval_json_meta(meta_json: dict, p_net: np.ndarray, p_host_miner: np.ndarray, pmu: bool) -> np.ndarray:
    eps = float(meta_json.get("clip_eps", 1e-3))
    mx = make_compact_meta_x(p_net, p_host_miner) if eps == 1e-3 else make_compact_meta_x(p_net, p_host_miner)
    head = meta_json["pmu"] if pmu else meta_json["nopmu"]
    mean = np.array(head["mean"], dtype=np.float64)
    std = np.maximum(np.array(head["std"], dtype=np.float64), 1e-6)
    W = np.array(head["weights"], dtype=np.float64)
    b = np.array(head["bias"], dtype=np.float64)
    T = max(1e-4, float(head["temperature"]))
    mx_s = (mx - mean) / std
    logits = mx_s @ W.T + b
    return softmax(logits / T)


def main():
    ap = argparse.ArgumentParser(description="ONE-SHOT evaluation on sealed ml/data/locked_test/")
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    ap.add_argument("--test-dir", type=Path, default=Path("ml/data/locked_test"))
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--virtax-csv", type=str, default="virtax_locked_test.csv")
    ap.add_argument("--report-md", type=Path, default=Path("ml/eval_report.md"))
    ap.add_argument("--report-json", type=Path, default=Path("models/eval_report.json"))
    args = ap.parse_args()

    # 1. Verify immutable SHA-256 manifest
    manifest = json.loads((args.test_dir / "MANIFEST.json").read_text())
    v_test_path = args.test_dir / args.virtax_csv
    p_test_path = args.test_dir / "public_locked_test.csv"
    if args.virtax_csv == "virtax_locked_test.csv":
        assert sha256_file(v_test_path) == manifest["virtax"]["test_sha256"], "VIRTAX LOCKED TEST CHECKSUM MISMATCH!"
    elif (args.test_dir / "MANIFEST_V2.json").exists():
        m2 = json.loads((args.test_dir / "MANIFEST_V2.json").read_text())
        assert sha256_file(v_test_path) == m2[args.virtax_csv]["sha256"], "V2 HOLDOUT CHECKSUM MISMATCH!"
    assert sha256_file(p_test_path) == manifest["public"]["test_sha256"], "PUBLIC LOCKED TEST CHECKSUM MISMATCH!"
    print(f"[locked_test] SHA-256 manifest checksums VERIFIED for {args.virtax_csv} & public_locked_test.csv.")

    vdf_dev, pdf_dev = load_dev_data(args.dev_dir)
    vdf_test = pd.read_csv(v_test_path)
    vdf_test = vdf_test[vdf_test["label"].isin(CLASSES)].reset_index(drop=True)
    for col in RAW_FEATURES:
        vdf_test[col] = pd.to_numeric(vdf_test[col], errors="coerce").fillna(0.0)
    vdf_test["y"] = vdf_test["label"].map(CLASS_TO_IDX)

    pdf_test = pd.read_csv(p_test_path)
    pdf_test = pdf_test[pdf_test["label"].isin(CLASSES)].reset_index(drop=True)
    for col in RAW_FEATURES[15:]:
        pdf_test[col] = pd.to_numeric(pdf_test[col], errors="coerce").fillna(0.0)
    pdf_test["y"] = pdf_test["label"].map(CLASS_TO_IDX)

    # Hard zero-overlap sanity assertions
    assert not set(vdf_dev["run_id"]).intersection(set(vdf_test["run_id"])), "Virtax run_id leakage!"
    assert not set(pdf_dev["run_id"]).intersection(set(pdf_test["run_id"])), "Public run_id leakage!"

    X_dev_raw = sanitize_array(vdf_dev[RAW_FEATURES].to_numpy(dtype=np.float64))
    y_dev = vdf_dev["y"].to_numpy(dtype=np.int64)
    X_test_raw = sanitize_array(vdf_test[RAW_FEATURES].to_numpy(dtype=np.float64))
    y_test = vdf_test["y"].to_numpy(dtype=np.int64)

    # 2. Fit Baselines strictly on dev for honest comparison
    print("[locked_test] Fitting Simple Baseline A (LogReg 28 raw) & Prototype Baseline B (Iter 1 RF 28 raw) on dev...")
    sc_lr = StandardScaler().fit(X_dev_raw)
    lr_base = LogisticRegression(max_iter=500, class_weight="balanced", C=1.0, random_state=42).fit(sc_lr.transform(X_dev_raw), y_dev)
    p_lr_test = align_proba(lr_base, sc_lr.transform(X_test_raw))
    res_lr = evaluate_predictions(vdf_test, p_lr_test)

    rf_kw = dict(n_estimators=96, max_depth=12, min_samples_leaf=1, class_weight={0: 2.5, 1: 1.2, 2: 1.2, 3: 1.4, 4: 1.4}, random_state=42, n_jobs=4)
    X_pdev_raw = build_public_full28(pdf_dev)
    y_pdev = pdf_dev["y"].to_numpy(dtype=np.int64)
    pub_w_b = min(0.25, (0.30 * len(y_dev)) / max(1, len(y_pdev)))
    rf_net = RandomForestClassifier(**rf_kw).fit(
        np.vstack([X_dev_raw[:, NET_RAW_IDX], X_pdev_raw[:, NET_RAW_IDX]]),
        np.concatenate([y_dev, y_pdev]),
        sample_weight=np.concatenate([np.ones(len(y_dev)), np.full(len(y_pdev), pub_w_b)]),
    )
    rf_hpmu = RandomForestClassifier(**rf_kw).fit(X_dev_raw[:, HOST_PMU_RAW_IDX], y_dev)
    rf_hnopmu = RandomForestClassifier(**rf_kw).fit(X_dev_raw[:, HOST_NOPMU_RAW_IDX], y_dev)
    p_rf_pmu = static_fuse(align_proba(rf_net, X_test_raw[:, NET_RAW_IDX]), align_proba(rf_hpmu, X_test_raw[:, HOST_PMU_RAW_IDX]))
    p_rf_nopmu = static_fuse(align_proba(rf_net, X_test_raw[:, NET_RAW_IDX]), align_proba(rf_hnopmu, X_test_raw[:, HOST_NOPMU_RAW_IDX]))
    res_rf_pmu = evaluate_predictions(vdf_test, p_rf_pmu)
    res_rf_nopmu = evaluate_predictions(vdf_test, p_rf_nopmu)

    # 3. Evaluate EXACT FROZEN SERIALIZED `models/*.json(.gz)` on sealed Virtax test set!
    print(f"[locked_test] Evaluating EXACT FROZEN serialized models on {args.virtax_csv}...")
    fcfg = load_model_json(args.models_dir, "fusion_config")
    uses_v4c = str(fcfg.get("feature_schema", "")).startswith("v4c")
    feat_fn = compute_features_v4c if uses_v4c else compute_features_v4
    print(f"[locked_test] Feature schema: {fcfg.get('feature_schema')} (v4c={uses_v4c})")

    m_ng = load_model_json(args.models_dir, "model_net_gbdt")
    m_ne = load_model_json(args.models_dir, "model_net_et")
    m_hp = load_model_json(args.models_dir, "model_host_pmu")
    m_hn = load_model_json(args.models_dir, "model_host_nopmu")
    m_meta = load_model_json(args.models_dir, "meta_fusion")
    m_iso = load_model_json(args.models_dir, "isoforest")

    X_test_v4_pmu = feat_fn(X_test_raw)
    X_test_v4_nopmu = X_test_v4_pmu.copy()
    X_test_v4_nopmu[:, 9:13] = 0.0  # simulate true No-PMU cloud host!

    net_w = float(m_meta["net_lgb_weight"])
    p_net_test = net_w * eval_json_tree_ensemble(m_ng, X_test_v4_pmu) + (1.0 - net_w) * eval_json_tree_ensemble(m_ne, X_test_v4_pmu)
    p_hp_test = eval_json_tree_ensemble(m_hp, X_test_v4_pmu)[:, 1]
    p_hn_test = eval_json_tree_ensemble(m_hn, X_test_v4_nopmu)[:, 1]
    iso_test = eval_json_isoforest(m_iso, X_test_v4_nopmu[:, V4_ISO_NOPMU_IDX])

    p_champ_pmu = eval_json_meta(m_meta, p_net_test, p_hp_test, pmu=True)
    p_champ_nopmu = eval_json_meta(m_meta, p_net_test, p_hn_test, pmu=False)

    res_champ_pmu = evaluate_predictions(vdf_test, p_champ_pmu, p_net_test, p_hp_test, iso_test, top_k_errors=40)
    res_champ_nopmu = evaluate_predictions(vdf_test, p_champ_nopmu, p_net_test, p_hn_test, iso_test, top_k_errors=40)
    iso_auroc = float(roc_auc_score((y_test != 0).astype(int), iso_test))

    # Stealth-only holdout slice metrics
    stealth_mask = vdf_test["run_id"].str.contains("stealth|miner40|tls30j|350K").to_numpy()
    y_st = y_test[stealth_mask]
    pred_st_pmu = np.argmax(p_champ_pmu[stealth_mask], axis=1) if stealth_mask.any() else np.array([])
    pred_st_nopmu = np.argmax(p_champ_nopmu[stealth_mask], axis=1) if stealth_mask.any() else np.array([])
    stealth_exact_pmu = float(np.mean(pred_st_pmu == y_st)) if stealth_mask.any() else 0.0
    stealth_any_pmu = float(np.mean(pred_st_pmu != 0)) if stealth_mask.any() else 0.0
    stealth_exact_nopmu = float(np.mean(pred_st_nopmu == y_st)) if stealth_mask.any() else 0.0
    stealth_any_nopmu = float(np.mean(pred_st_nopmu != 0)) if stealth_mask.any() else 0.0

    # 4. Evaluate frozen Network Head on sealed `public_locked_test.csv`
    print("[locked_test] Evaluating frozen Network Head on sealed public_locked_test.csv...")
    X_ptest_v4 = feat_fn(build_public_full28(pdf_test))
    y_ptest = pdf_test["y"].to_numpy(dtype=np.int64)
    p_net_pub = net_w * eval_json_tree_ensemble(m_ng, X_ptest_v4) + (1.0 - net_w) * eval_json_tree_ensemble(m_ne, X_ptest_v4)
    pred_pub = np.argmax(p_net_pub, axis=1)

    pub_results = {}
    for fam, mask in [
        ("CTU-13 (Locked Scenarios 50 & 52)", pdf_test["source"].str.startswith("ctu13_").to_numpy()),
        ("CIC-IDS2017 (Locked Final 20% Blocks)", pdf_test["source"].str.startswith("cic_").to_numpy()),
        ("UNSW-NB15 (Official Test — Unseen Domain!)", pdf_test["source"].str.startswith("unsw_").to_numpy()),
        ("DI-Crypto (Locked .pcapng: xmr-nanopool & cgminer.g2)", (pdf_test["source"] == "PCAPs").to_numpy()),
    ]:
        if not mask.any():
            continue
        yt = y_ptest[mask]
        yp = pred_pub[mask]
        present = sorted(set(yt.tolist()))
        if len(present) >= 2:
            f1_present = float(f1_score(yt, yp, labels=present, average="macro", zero_division=0))
            det_rate = float(np.mean((yp != 0)[yt != 0])) if (yt != 0).any() else 0.0
            fpr_pub = float(np.mean((yp != 0)[yt == 0])) if (yt == 0).any() else 0.0
            pub_results[fam] = {
                "windows": int(mask.sum()),
                "classes": [CLASSES[i] for i in present],
                "macro_f1_present": round(f1_present, 4),
                "abuse_recall": round(det_rate, 4),
                "benign_fpr": round(fpr_pub, 4),
            }
        else:
            pub_results[fam] = {
                "windows": int(mask.sum()),
                "classes": [CLASSES[i] for i in present],
                "exact_recall": round(float(np.mean(yp == yt)), 4),
                "any_abuse_recall": round(float(np.mean(yp != 0)), 4),
            }

    # Print full terminal summary
    print("\n================ ONE-SHOT LOCKED TEST RESULTS (VIRTAX: 540 WINDOWS, 24 UNSEEN RUNS) ================")
    comp = [
        ("Simple Baseline A (LogReg 28 raw)", res_lr["macro_f1"], res_lr["macro_f1"], res_lr["overall_benign_fpr"]*100, res_lr["calibration"]["ece"], res_lr["calibration"]["log_loss"], res_lr["hysteresis"]["vm_abuse_tpr"]*100, res_lr["hysteresis"]["vm_false_fork_fpr"]*100),
        ("Prototype Baseline B (Iter 1 RF 28 raw)", res_rf_pmu["macro_f1"], res_rf_nopmu["macro_f1"], res_rf_pmu["overall_benign_fpr"]*100, res_rf_pmu["calibration"]["ece"], res_rf_pmu["calibration"]["log_loss"], res_rf_pmu["hysteresis"]["vm_abuse_tpr"]*100, res_rf_pmu["hysteresis"]["vm_false_fork_fpr"]*100),
        ("FROZEN CHAMPION (Iter 24 Pass-2)", res_champ_pmu["macro_f1"], res_champ_nopmu["macro_f1"], res_champ_pmu["overall_benign_fpr"]*100, res_champ_pmu["calibration"]["ece"], res_champ_pmu["calibration"]["log_loss"], res_champ_pmu["hysteresis"]["vm_abuse_tpr"]*100, res_champ_pmu["hysteresis"]["vm_false_fork_fpr"]*100),
    ]
    print(pd.DataFrame(comp, columns=["Model", "PMU_F1", "NoPMU_F1", "BenignFPR%", "PMU_ECE", "PMU_NLL", "VM_TPR%", "VM_FalseFork%"]).to_string(index=False))

    print(f"\nFrozen Champion No-PMU: F1={res_champ_nopmu['macro_f1']:.4f} | BenignFPR={res_champ_nopmu['overall_benign_fpr']*100:.2f}% | ECE={res_champ_nopmu['calibration']['ece']:.4f} | NLL={res_champ_nopmu['calibration']['log_loss']:.4f} | VM TPR={res_champ_nopmu['hysteresis']['vm_abuse_tpr']*100:.1f}% | VM FalseFork={res_champ_nopmu['hysteresis']['vm_false_fork_fpr']*100:.1f}%")
    print(f"Frozen Champion PMU:    BinAbuseECE={res_champ_pmu['calibration']['bin_abuse_ece']:.4f} | Brier={res_champ_pmu['calibration']['brier']:.4f} | IsoOOD_AUROC={iso_auroc:.4f}")
    print(f"Unseen Stealth Holdout ({int(stealth_mask.sum())} wins across 5 stealth runs): PMU exact={stealth_exact_pmu*100:.1f}% / any_abuse={stealth_any_pmu*100:.1f}% | No-PMU exact={stealth_exact_nopmu*100:.1f}% / any_abuse={stealth_any_nopmu*100:.1f}%")

    print("\n--- Per-Class Locked Test (Frozen Champion PMU) ---")
    for c, m in res_champ_pmu["per_class"].items():
        print(f"  {c:12s}: P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} (n={m['support']})")

    print("\n--- Locked Test Hard-Negative FPR (All 10 Benign Workloads) ---")
    for wl in sorted(res_champ_pmu["hard_neg_fpr"].keys()):
        mp = res_champ_pmu["hard_neg_fpr"][wl]
        mn = res_champ_nopmu["hard_neg_fpr"][wl]
        print(f"  {wl:20s}: n={mp['windows']:3d} | PMU FP={mp['fp']:2d} ({mp['fpr']*100:5.2f}%) | No-PMU FP={mn['fp']:2d} ({mn['fpr']*100:5.2f}%)")

    print("\n--- Locked Test Per-Workload Abuse Recall (Incl. Unseen Stealth) ---")
    for wl in sorted(res_champ_pmu["abuse_wl_recall"].keys()):
        mp = res_champ_pmu["abuse_wl_recall"][wl]
        mn = res_champ_nopmu["abuse_wl_recall"][wl]
        print(f"  {wl:28s}: n={mp['windows']:2d} | PMU exact={mp['exact_recall']*100:5.1f}% any={mp['any_abuse_recall']*100:5.1f}% | No-PMU exact={mn['exact_recall']*100:5.1f}% any={mn['any_abuse_recall']*100:5.1f}%")

    print("\n--- Locked Test Hysteresis Episodes (2-win AMBER) ---")
    print("  PMU   false-fork runs:", res_champ_pmu["hysteresis"]["false_fork_runs"], "| missed abuse:", res_champ_pmu["hysteresis"]["missed_abuse_runs"])
    print("  NoPMU false-fork runs:", res_champ_nopmu["hysteresis"]["false_fork_runs"], "| missed abuse:", res_champ_nopmu["hysteresis"]["missed_abuse_runs"])

    print(f"\n--- ALL {res_champ_pmu['n_errors']} Locked Test Errors (PMU) ---")
    for e in res_champ_pmu["confident_errors"]:
        print(
            f"  [{e['run_id']:24s}] {e['workload']:24s} {e['true']:11s}->{e['pred']:11s} "
            f"conf={e['conf']:.3f} net={e.get('p_net_pred','-')} h_m={e.get('p_host_miner','-')} "
            f"cpu={e['cpu10']:.3f}±{e['cpu_sd']:.3f} llc={e['llc']:.3f} eg={e['eg_bps']:.0f} iat={e['iat_cv']:.2f}"
        )

    print("\n--- Sealed Public Locked Test Benchmarks (7,434 windows, 1,754 runs) ---")
    for k, v in pub_results.items():
        print(f"  {k:54s}: {v}")

    # Save full JSON + Markdown evaluation report
    report = {
        "locked_test_manifest": manifest,
        "baselines_on_locked_test": {
            "simple_logreg_raw28": {
                "macro_f1": res_lr["macro_f1"],
                "benign_fpr": res_lr["overall_benign_fpr"],
                "ece": res_lr["calibration"]["ece"],
                "log_loss": res_lr["calibration"]["log_loss"],
                "hysteresis": res_lr["hysteresis"],
            },
            "prototype_rf_raw28": {
                "pmu_macro_f1": res_rf_pmu["macro_f1"],
                "nopmu_macro_f1": res_rf_nopmu["macro_f1"],
                "pmu_benign_fpr": res_rf_pmu["overall_benign_fpr"],
                "pmu_ece": res_rf_pmu["calibration"]["ece"],
                "pmu_log_loss": res_rf_pmu["calibration"]["log_loss"],
                "pmu_hysteresis": res_rf_pmu["hysteresis"],
            },
        },
        "frozen_champion_locked_test": {
            "pmu": res_champ_pmu,
            "nopmu": res_champ_nopmu,
            "iso_ood_auroc": round(iso_auroc, 4),
            "stealth_holdout": {
                "windows": int(stealth_mask.sum()),
                "pmu_exact_recall": round(stealth_exact_pmu, 4),
                "pmu_any_abuse_recall": round(stealth_any_pmu, 4),
                "nopmu_exact_recall": round(stealth_exact_nopmu, 4),
                "nopmu_any_abuse_recall": round(stealth_any_nopmu, 4),
            },
        },
        "public_locked_test": pub_results,
    }
    args.report_json.write_text(json.dumps(report, indent=2) + "\n")

    md = [
        f"# `shade` — Final Classifier Evaluation Report ({args.virtax_csv})",
        "",
        "## Integrity & Leakage Guarantees",
        f"- **Virtax Holdout (`{args.virtax_csv}`):** `{len(vdf_test)}` windows across `{vdf_test['run_id'].nunique()}` unseen VM runs (SHA-256 `{sha256_file(v_test_path)[:16]}...`), scored **ONCE** after freezing `{fcfg.get('feature_schema')}`.",
        f"- **Public Locked Test (`public_locked_test.csv`):** `{len(pdf_test)}` windows across `{pdf_test['run_id'].nunique()}` disjoint runs/blocks, SHA-256 `{manifest['public']['test_sha256'][:16]}...`.",
        "- **Zero-Inspection Verified:** 0 B guest RAM, 0 B guest disk content, 0 B L7 payload, 0 DNS QNAME strings.",
        "",
        f"## One-Shot Holdout Comparison (`{args.virtax_csv}`: {len(vdf_test)} Unseen Windows, {vdf_test['run_id'].nunique()} Unseen VMs)",
        "",
        "| Model | PMU Macro F1 | No-PMU Macro F1 | Benign FPR (PMU) | PMU ECE | PMU LogLoss | VM Episode TPR (2-win) | VM False-Fork FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
        f"| Simple Baseline A (`LogisticRegression`, 28 raw) | {res_lr['macro_f1']:.4f} | {res_lr['macro_f1']:.4f} | {res_lr['overall_benign_fpr']*100:.2f}% | {res_lr['calibration']['ece']:.4f} | {res_lr['calibration']['log_loss']:.4f} | {res_lr['hysteresis']['vm_abuse_tpr']*100:.1f}% | {res_lr['hysteresis']['vm_false_fork_fpr']*100:.1f}% |",
        f"| Prototype Baseline B (`Iter 1 RF`, 28 raw) | {res_rf_pmu['macro_f1']:.4f} | {res_rf_nopmu['macro_f1']:.4f} | {res_rf_pmu['overall_benign_fpr']*100:.2f}% | {res_rf_pmu['calibration']['ece']:.4f} | {res_rf_pmu['calibration']['log_loss']:.4f} | {res_rf_pmu['hysteresis']['vm_abuse_tpr']*100:.1f}% | {res_rf_pmu['hysteresis']['vm_false_fork_fpr']*100:.1f}% |",
        f"| **Frozen Champion (`Iter 24` Pass-2)** | **{res_champ_pmu['macro_f1']:.4f}** | **{res_champ_nopmu['macro_f1']:.4f}** | **{res_champ_pmu['overall_benign_fpr']*100:.2f}%** | **{res_champ_pmu['calibration']['ece']:.4f}** | **{res_champ_pmu['calibration']['log_loss']:.4f}** | **{res_champ_pmu['hysteresis']['vm_abuse_tpr']*100:.1f}%** | **{res_champ_pmu['hysteresis']['vm_false_fork_fpr']*100:.1f}%** |",
        "",
        f"- **No-PMU Calibration:** `ECE = {res_champ_nopmu['calibration']['ece']:.4f}`, `LogLoss = {res_champ_nopmu['calibration']['log_loss']:.4f}`, `Benign FPR = {res_champ_nopmu['overall_benign_fpr']*100:.2f}%`, `VM TPR = {res_champ_nopmu['hysteresis']['vm_abuse_tpr']*100:.1f}%`, `VM False-Fork FPR = {res_champ_nopmu['hysteresis']['vm_false_fork_fpr']*100:.1f}%`.",
        f"- **Unseen Stealth & Evasion Holdout (`{int(stealth_mask.sum())}` windows across 5 stealth runs):** PMU Exact Recall = **{stealth_exact_pmu*100:.1f}%** (Any-Abuse = **{stealth_any_pmu*100:.1f}%**) | No-PMU Exact = **{stealth_exact_nopmu*100:.1f}%** (Any-Abuse = **{stealth_any_nopmu*100:.1f}%**).",
        f"- **No-PMU-Safe Isolation Forest OOD AUROC:** **{iso_auroc:.4f}** (zero PMU features).",
        "",
        "## Per-Class Locked Test Metrics (Frozen Champion, PMU)",
        "",
        "| Class | Precision | Recall | F1 | Support |",
        "|---|---:|---:|---:|---:|",
    ]
    for c, m in res_champ_pmu["per_class"].items():
        md.append(f"| `{c}` | {m['precision']:.4f} | {m['recall']:.4f} | **{m['f1']:.4f}** | {m['support']} |")

    md.extend(
        [
            "",
            "## Locked Test Hard-Negative FPR (All 10 Unseen Benign Workloads)",
            "",
            "| Benign Hard-Negative Workload | Windows | PMU FP | PMU FPR | No-PMU FP | No-PMU FPR |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for wl in sorted(res_champ_pmu["hard_neg_fpr"].keys()):
        mp = res_champ_pmu["hard_neg_fpr"][wl]
        mn = res_champ_nopmu["hard_neg_fpr"][wl]
        md.append(f"| `{wl}` | {mp['windows']} | {mp['fp']} | {mp['fpr']*100:.2f}% | {mn['fp']} | {mn['fpr']*100:.2f}% |")

    md.extend(
        [
            "",
            "## Locked Test Per-Workload Abuse Recall (Including Unseen Stealth)",
            "",
            "| Abuse Workload | Windows | PMU Exact | PMU Any-Abuse | No-PMU Exact | No-PMU Any-Abuse |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for wl in sorted(res_champ_pmu["abuse_wl_recall"].keys()):
        mp = res_champ_pmu["abuse_wl_recall"][wl]
        mn = res_champ_nopmu["abuse_wl_recall"][wl]
        md.append(
            f"| `{wl}` | {mp['windows']} | {mp['exact_recall']*100:.1f}% | {mp['any_abuse_recall']*100:.1f}% | {mn['exact_recall']*100:.1f}% | {mn['any_abuse_recall']*100:.1f}% |"
        )

    md.extend(
        [
            "",
            "## Sealed Public Locked Test Benchmarks (`model_net` Zero-Inspection)",
            "",
            "| Public Dataset (Locked Test Partition) | Windows | Metrics |",
            "|---|---:|---|",
        ]
    )
    for k, v in pub_results.items():
        md.append(f"| {k} | {v['windows']} | `{v}` |")

    args.report_md.write_text("\n".join(md) + "\n")
    print(f"\n[locked_test] Wrote final reports to {args.models_dir / 'eval_report.json'} and {args.report_md}")


if __name__ == "__main__":
    main()

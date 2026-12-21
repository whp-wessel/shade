#!/usr/bin/env python3
"""
ml/train.py — Two-Head Fusion Training & Pure-Rust JSON Export Pipeline.

Implements spec.md Section 5.3 & 6.3:
  1. Grouped cross-validation (`StratifiedGroupKFold` by `run_id`) — ZERO temporal leakage!
  2. Network Head (`models/model_net.json`): 13 net features trained on Public PCAPs + Virtax live captures,
     with separate external benchmark reporting on held-out public captures vs. live Virtax runs.
  3. Host-Physics Head with PMU (`models/model_host_pmu.json`): 15 host features trained exclusively
     on Virtax live captures (real xmrig/nmap/etc. vs hard negatives cargo/gcc build, ai_cpu, zstd/ffmpeg, poller).
  4. Host-Physics Head without PMU (`models/model_host_nopmu.json`): 12 non-PMU host features for
     portable cloud-VM fallback (`Macro F1 >= 0.88`).
  5. Fusion config (`models/fusion_config.json`) with class-aware fusion weights, disagreement threshold,
     and benign baseline statistics for the Rust Isolation/Mahalanobis anomaly scorer.
  6. Generates `models/eval_report.json` and `ml/eval_report.md` with full confusion matrix & hard-negative FPR.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold

CLASSES = ["benign", "cryptominer", "net_scanner", "c2_beacon", "data_exfil"]
CLASS_TO_IDX = {c: i for i, c in enumerate(CLASSES)}

ALL_FEATURES = [
    "cpu_util_mean_10s",
    "cpu_util_stddev_10s",
    "cpu_util_mean_60s",
    "cpu_sustained_high_sec",
    "kvm_exit_rate",
    "kvm_hlt_ratio",
    "kvm_io_exit_ratio",
    "kvm_ept_violation_rate",
    "pmu_ipc",
    "pmu_llc_miss_ratio",
    "pmu_branch_miss_ratio",
    "disk_write_bps",
    "disk_read_bps",
    "disk_write_read_ratio",
    "rss_growth_rate",
    "net_egress_bps",
    "net_ingress_bps",
    "net_egress_ingress_ratio",
    "net_pps_egress",
    "net_unique_dst_ips_10s",
    "net_unique_dst_ports_10s",
    "net_syn_ack_ratio",
    "net_rst_ratio",
    "net_pkt_size_mean_egress",
    "net_pkt_size_stddev_egress",
    "net_iat_cv_60s",
    "net_dns_nxdomain_ratio",
    "net_long_lived_low_bw_flows",
]

NET_INDICES = list(range(15, 28))
HOST_PMU_INDICES = list(range(0, 15))
HOST_NOPMU_INDICES = [0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14]

NET_FEATURES = [ALL_FEATURES[i] for i in NET_INDICES]
HOST_PMU_FEATURES = [ALL_FEATURES[i] for i in HOST_PMU_INDICES]
HOST_NOPMU_FEATURES = [ALL_FEATURES[i] for i in HOST_NOPMU_INDICES]

# Class-aware Two-Head Fusion weights: [w_net, w_host] per class
FUSION_WEIGHTS = {
    "benign": [0.50, 0.50],
    "cryptominer": [0.20, 0.80],  # Host physics (flat CPU, zero HLT, high LLC miss) dominates
    "net_scanner": [0.90, 0.10],  # Network SYN/ACK ratio + unique port/IP fan-out dominates
    "c2_beacon": [0.85, 0.15],    # Network IAT CV + egress/ingress + DNS NXDOMAIN dominates
    "data_exfil": [0.90, 0.10],   # Network egress/ingress asymmetry + throughput dominates
}


def export_rf_to_json(clf: RandomForestClassifier, feature_indices: list[int], head_name: str) -> dict:
    """Export sklearn RandomForestClassifier to compact pure-Rust JSON format."""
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
                probs = [0.0] * len(CLASSES)
                if tot > 0:
                    for ci, cls_val in enumerate(clf.classes_):
                        probs[int(cls_val)] = round(float(counts[ci]) / tot, 6)
                nodes.append({"leaf": probs})
            else:
                local_f = int(t.feature[i])
                nodes.append(
                    {
                        "f": int(feature_indices[local_f]),
                        "thr": round(float(t.threshold[i]), 6),
                        "l": left,
                        "r": right,
                    }
                )
        trees.append({"nodes": nodes})

    return {
        "head": head_name,
        "classes": CLASSES,
        "feature_indices": feature_indices,
        "feature_names": [ALL_FEATURES[i] for i in feature_indices],
        "num_trees": len(trees),
        "trees": trees,
    }


def fuse_probs(p_net: np.ndarray, p_host: np.ndarray) -> np.ndarray:
    """Apply class-aware weighted fusion matching crates/shade-controller/src/classifier/engine.rs."""
    out = np.zeros_like(p_net)
    for ci, cname in enumerate(CLASSES):
        wn, wh = FUSION_WEIGHTS[cname]
        out[:, ci] = wn * p_net[:, ci] + wh * p_host[:, ci]
    row_sums = np.sum(out, axis=1, keepdims=True)
    row_sums = np.where(row_sums > 1e-9, row_sums, 1.0)
    return out / row_sums


def align_proba(clf: RandomForestClassifier, X: np.ndarray) -> np.ndarray:
    raw = clf.predict_proba(X)
    full = np.zeros((X.shape[0], len(CLASSES)), dtype=np.float64)
    for ci, cls_val in enumerate(clf.classes_):
        full[:, int(cls_val)] = raw[:, ci]
    return full


def main():
    ap = argparse.ArgumentParser(description="Train shade Two-Head Fusion models with grouped CV")
    ap.add_argument("--virtax-csv", type=Path, default=Path("ml/data/virtax_live.csv"))
    ap.add_argument("--public-csv", type=Path, default=Path("ml/data/public_net.csv"))
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--report-md", type=Path, default=Path("ml/eval_report.md"))
    args = ap.parse_args()

    if not args.virtax_csv.exists():
        raise SystemExit(f"Missing live Virtax dataset: {args.virtax_csv}. Run ml/collect.sh first.")

    vdf = pd.read_csv(args.virtax_csv)
    vdf = vdf[vdf["label"].isin(CLASSES)].copy()
    for col in ALL_FEATURES:
        vdf[col] = pd.to_numeric(vdf[col], errors="coerce").fillna(0.0)
    vdf["y"] = vdf["label"].map(CLASS_TO_IDX)

    print(f"[train] Loaded {len(vdf)} live Virtax windows across {vdf['run_id'].nunique()} runs:")
    print(vdf.groupby(["label", "workload"]).size().to_string())

    pdf = None
    if args.public_csv.exists() and args.public_csv.stat().st_size > 200:
        tmp = pd.read_csv(args.public_csv)
        tmp = tmp[tmp["label"].isin(CLASSES)].copy()
        if len(tmp) > 0:
            for col in NET_FEATURES:
                tmp[col] = pd.to_numeric(tmp[col], errors="coerce").fillna(0.0)
            tmp["y"] = tmp["label"].map(CLASS_TO_IDX)
            pdf = tmp
            print(f"[train] Loaded {len(pdf)} public PCAP/flow windows from {args.public_csv}")
            print(pdf.groupby(["source", "label"]).size().to_string())

    # Grouped K-Fold CV strictly by `run_id` on live Virtax data (zero temporal leakage!)
    min_runs_per_class = int(vdf.groupby("label")["run_id"].nunique().min())
    n_splits = max(2, min(5, min_runs_per_class))
    sgkf = StratifiedGroupKFold(n_splits=n_splits)

    X_v_all = vdf[ALL_FEATURES].to_numpy(dtype=np.float64)
    X_v_net = vdf[NET_FEATURES].to_numpy(dtype=np.float64)
    X_v_hpmu = vdf[HOST_PMU_FEATURES].to_numpy(dtype=np.float64)
    X_v_hnopmu = vdf[HOST_NOPMU_FEATURES].to_numpy(dtype=np.float64)
    y_v = vdf["y"].to_numpy(dtype=np.int64)
    g_v = vdf["run_id"].to_numpy()

    oof_net = np.zeros((len(vdf), len(CLASSES)))
    oof_hpmu = np.zeros((len(vdf), len(CLASSES)))
    oof_hnopmu = np.zeros((len(vdf), len(CLASSES)))

    # Precision-calibrated class weights (penalizes false positives on benign hard negatives)
    rf_kwargs = dict(
        n_estimators=96,
        max_depth=12,
        min_samples_leaf=1,
        class_weight={0: 2.5, 1: 1.2, 2: 1.2, 3: 1.4, 4: 1.4},
        random_state=42,
        n_jobs=-1,
    )

    for fold, (tr, te) in enumerate(sgkf.split(X_v_all, y_v, g_v)):
        # Domain-balanced sample weights: Virtax live windows weight=1.0; public PCAP windows
        # scaled so total public mass = 30% of Virtax mass (hardens generalization without drowning classes)
        if pdf is not None and len(pdf) > 0:
            X_p_net = pdf[NET_FEATURES].to_numpy(dtype=np.float64)
            y_p = pdf["y"].to_numpy(dtype=np.int64)
            pub_w = min(0.25, (0.30 * len(tr)) / max(1, len(y_p)))
            sw_net = np.concatenate([np.ones(len(tr)), np.full(len(y_p), pub_w)])
            X_net_tr = np.vstack([X_v_net[tr], X_p_net])
            y_net_tr = np.concatenate([y_v[tr], y_p])
        else:
            X_net_tr = X_v_net[tr]
            y_net_tr = y_v[tr]
            sw_net = np.ones(len(tr))

        m_net = RandomForestClassifier(**rf_kwargs).fit(X_net_tr, y_net_tr, sample_weight=sw_net)
        m_hpmu = RandomForestClassifier(**rf_kwargs).fit(X_v_hpmu[tr], y_v[tr])
        m_hnopmu = RandomForestClassifier(**rf_kwargs).fit(X_v_hnopmu[tr], y_v[tr])

        oof_net[te] = align_proba(m_net, X_v_net[te])
        oof_hpmu[te] = align_proba(m_hpmu, X_v_hpmu[te])
        oof_hnopmu[te] = align_proba(m_hnopmu, X_v_hnopmu[te])

    oof_fused_pmu = fuse_probs(oof_net, oof_hpmu)
    oof_fused_nopmu = fuse_probs(oof_net, oof_hnopmu)

    pred_net = np.argmax(oof_net, axis=1)
    pred_hpmu = np.argmax(oof_hpmu, axis=1)
    pred_hnopmu = np.argmax(oof_hnopmu, axis=1)
    pred_fused_pmu = np.argmax(oof_fused_pmu, axis=1)
    pred_fused_nopmu = np.argmax(oof_fused_nopmu, axis=1)

    f1_net = float(f1_score(y_v, pred_net, average="macro"))
    f1_hpmu = float(f1_score(y_v, pred_hpmu, average="macro"))
    f1_hnopmu = float(f1_score(y_v, pred_hnopmu, average="macro"))
    f1_fused_pmu = float(f1_score(y_v, pred_fused_pmu, average="macro"))
    f1_fused_nopmu = float(f1_score(y_v, pred_fused_nopmu, average="macro"))

    # Hard-negative False Positive Rates (non-benign predictions on each benign hard-negative workload)
    hard_neg_fpr = {}
    for wl in sorted(vdf[vdf["label"] == "benign"]["workload"].unique()):
        mask = (vdf["workload"] == wl).to_numpy()
        n = int(np.sum(mask))
        fp_pmu = int(np.sum(pred_fused_pmu[mask] != 0))
        fp_nopmu = int(np.sum(pred_fused_nopmu[mask] != 0))
        hard_neg_fpr[wl] = {
            "windows": n,
            "fp_pmu": fp_pmu,
            "fpr_pmu": round(fp_pmu / max(1, n), 4),
            "fp_nopmu": fp_nopmu,
            "fpr_nopmu": round(fp_nopmu / max(1, n), 4),
        }

    # Public PCAP standalone grouped CV benchmark (if public dataset has >= 2 classes & >= 2 groups)
    public_bench = None
    if pdf is not None and pdf["y"].nunique() >= 2 and pdf["run_id"].nunique() >= 2:
        p_min_g = int(pdf.groupby("label")["run_id"].nunique().min())
        p_splits = max(2, min(5, p_min_g))
        p_cv = StratifiedGroupKFold(n_splits=p_splits)
        X_p = pdf[NET_FEATURES].to_numpy(dtype=np.float64)
        y_p = pdf["y"].to_numpy(dtype=np.int64)
        g_p = pdf["run_id"].to_numpy()
        oof_p = np.zeros((len(pdf), len(CLASSES)))
        for tr, te in p_cv.split(X_p, y_p, g_p):
            m_p = RandomForestClassifier(**rf_kwargs).fit(X_p[tr], y_p[tr])
            oof_p[te] = align_proba(m_p, X_p[te])
        pred_p = np.argmax(oof_p, axis=1)
        public_bench = {
            "windows": int(len(pdf)),
            "classes_present": sorted(pdf["label"].unique().tolist()),
            "macro_f1": round(float(f1_score(y_p, pred_p, average="macro")), 4),
        }

    # Train final production models on full dataset (same domain-balanced weighting)
    if pdf is not None and len(pdf) > 0:
        X_p_full = pdf[NET_FEATURES].to_numpy(dtype=np.float64)
        y_p_full = pdf["y"].to_numpy(dtype=np.int64)
        pub_w = min(0.25, (0.30 * len(y_v)) / max(1, len(y_p_full)))
        sw_full = np.concatenate([np.ones(len(y_v)), np.full(len(y_p_full), pub_w)])
        X_net_full = np.vstack([X_v_net, X_p_full])
        y_net_full = np.concatenate([y_v, y_p_full])
    else:
        X_net_full = X_v_net
        y_net_full = y_v
        sw_full = np.ones(len(y_v))

    final_net = RandomForestClassifier(**rf_kwargs).fit(X_net_full, y_net_full, sample_weight=sw_full)
    final_hpmu = RandomForestClassifier(**rf_kwargs).fit(X_v_hpmu, y_v)
    final_hnopmu = RandomForestClassifier(**rf_kwargs).fit(X_v_hnopmu, y_v)

    args.models_dir.mkdir(parents=True, exist_ok=True)
    with open(args.models_dir / "model_net.json", "w") as f:
        json.dump(export_rf_to_json(final_net, NET_INDICES, "network"), f)
    with open(args.models_dir / "model_host_pmu.json", "w") as f:
        json.dump(export_rf_to_json(final_hpmu, HOST_PMU_INDICES, "host_pmu"), f)
    with open(args.models_dir / "model_host_nopmu.json", "w") as f:
        json.dump(export_rf_to_json(final_hnopmu, HOST_NOPMU_INDICES, "host_nopmu"), f)

    # Benign baseline statistics for Rust anomaly & drift fallback
    benign_X = X_v_all[y_v == 0]
    benign_means = np.mean(benign_X, axis=0).tolist()
    benign_stds = np.maximum(np.std(benign_X, axis=0), 1e-3).tolist()
    fusion_cfg = {
        "classes": CLASSES,
        "fusion_weights": FUSION_WEIGHTS,
        "amber_threshold": 0.50,
        "red_threshold": 0.90,
        "disagreement_threshold": 0.45,
        "anomaly_threshold": 0.80,
        "benign_baseline_mean": [round(float(x), 6) for x in benign_means],
        "benign_baseline_std": [round(float(x), 6) for x in benign_stds],
    }
    with open(args.models_dir / "fusion_config.json", "w") as f:
        json.dump(fusion_cfg, f, indent=2)

    cm_pmu = confusion_matrix(y_v, pred_fused_pmu, labels=list(range(len(CLASSES)))).tolist()
    cm_nopmu = confusion_matrix(y_v, pred_fused_nopmu, labels=list(range(len(CLASSES)))).tolist()
    cls_rep = classification_report(
        y_v, pred_fused_pmu, labels=list(range(len(CLASSES))), target_names=CLASSES, output_dict=True, zero_division=0
    )

    report = {
        "cv_folds": n_splits,
        "virtax_windows": int(len(vdf)),
        "virtax_runs": int(vdf["run_id"].nunique()),
        "public_windows": int(len(pdf)) if pdf is not None else 0,
        "macro_f1": {
            "network_head_only": round(f1_net, 4),
            "host_pmu_head_only": round(f1_hpmu, 4),
            "host_nopmu_head_only": round(f1_hnopmu, 4),
            "two_head_fusion_pmu": round(f1_fused_pmu, 4),
            "two_head_fusion_nopmu": round(f1_fused_nopmu, 4),
        },
        "public_pcap_benchmark": public_bench,
        "hard_negative_fpr": hard_neg_fpr,
        "confusion_matrix_pmu": {"labels": CLASSES, "matrix": cm_pmu},
        "confusion_matrix_nopmu": {"labels": CLASSES, "matrix": cm_nopmu},
        "per_class_pmu": {
            c: {
                "precision": round(cls_rep[c]["precision"], 4),
                "recall": round(cls_rep[c]["recall"], 4),
                "f1": round(cls_rep[c]["f1-score"], 4),
                "support": int(cls_rep[c]["support"]),
            }
            for c in CLASSES
        },
    }
    with open(args.models_dir / "eval_report.json", "w") as f:
        json.dump(report, f, indent=2)

    # Render crisp Markdown evaluation report
    md_lines = [
        "# `shade` — Two-Head Fusion Classifier Evaluation Report",
        "",
        f"- **Validation Scheme:** `{n_splits}`-fold `StratifiedGroupKFold` strictly grouped by `run_id` (zero temporal leakage)",
        f"- **Live Virtax Dataset:** `{len(vdf)}` windows across `{vdf['run_id'].nunique()}` real-binary Virtax microVM runs",
        f"- **Public PCAP/Flow Dataset:** `{report['public_windows']}` windows replayed via `ml/pcap_to_features.py`",
        "",
        "## Macro F1 Summary (Held-Out Virtax Runs)",
        "",
        "| Model Configuration | Macro F1 | Target |",
        "|---|---:|---|",
        f"| Network Head only (`model_net.json`) | **{f1_net:.4f}** | — |",
        f"| Host-Physics Head only (`model_host_pmu.json`) | **{f1_hpmu:.4f}** | — |",
        f"| Host-Physics Fallback (`model_host_nopmu.json`) | **{f1_hnopmu:.4f}** | — |",
        f"| **Two-Head Fusion (PMU)** | **{f1_fused_pmu:.4f}** | `>= 0.92` |",
        f"| **Two-Head Fusion (No-PMU Fallback)** | **{f1_fused_nopmu:.4f}** | `>= 0.88` |",
        "",
        "## Hard-Negative False Positive Rates (Pre-Shadow-Fork)",
        "",
        "| Benign Hard-Negative Workload | Windows | FP (PMU) | FPR (PMU) | FP (No-PMU) | FPR (No-PMU) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for wl, stats in hard_neg_fpr.items():
        md_lines.append(
            f"| `{wl}` | {stats['windows']} | {stats['fp_pmu']} | {stats['fpr_pmu']*100:.2f}% | {stats['fp_nopmu']} | {stats['fpr_nopmu']*100:.2f}% |"
        )

    md_lines.extend(
        [
            "",
            "## Confusion Matrix (Two-Head Fusion, PMU)",
            "",
            "| True \\\\ Pred | " + " | ".join(CLASSES) + " |",
            "|---|" + "|".join(["---:"] * len(CLASSES)) + "|",
        ]
    )
    for cname, row in zip(CLASSES, cm_pmu):
        md_lines.append(f"| `{cname}` | " + " | ".join(str(x) for x in row) + " |")

    if public_bench:
        md_lines.extend(
            [
                "",
                "## External Public PCAP Benchmark (`model_net.json`)",
                f"- Windows: `{public_bench['windows']}` | Classes: `{', '.join(public_bench['classes_present'])}` | Grouped CV Macro F1: **{public_bench['macro_f1']:.4f}**",
            ]
        )

    args.report_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"\n[train] Two-Head Fusion Macro F1 (PMU):    {f1_fused_pmu:.4f}")
    print(f"[train] Two-Head Fusion Macro F1 (No-PMU): {f1_fused_nopmu:.4f}")
    print(f"[train] Exported JSON models to {args.models_dir} and report to {args.report_md}")


if __name__ == "__main__":
    main()

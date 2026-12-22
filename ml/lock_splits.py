#!/usr/bin/env python3
"""
ml/lock_splits.py — Strictly lock away untouched dev vs. locked_test splits BEFORE modeling.

Enforces hard zero-leakage invariants:
  1. Virtax live: `run_id` starting with `testlock_` goes ONLY to `ml/data/locked_test/virtax_locked_test.csv`.
     Zero `run_id` or `machine_id` overlap with `ml/data/dev/virtax_dev.csv`.
  2. Public datasets: `split_hint == 'test'` goes ONLY to `ml/data/locked_test/public_locked_test.csv`.
     Zero `run_id` overlap with `ml/data/dev/public_dev.csv`.
  3. Writes SHA-256 checksums to `ml/data/locked_test/MANIFEST.json` so the locked test set is
     verifiably immutable and scored ONCE only after the final model is frozen.
"""
import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def lock_public(public_csv: Path, dev_dir: Path, test_dir: Path) -> dict:
    df = pd.read_csv(public_csv)
    test_mask = df["split_hint"].astype(str).str.lower() == "test"
    dev_df = df[~test_mask].copy()
    test_df = df[test_mask].copy()

    # Hard leakage assertion: zero run_id overlap
    overlap = set(dev_df["run_id"]).intersection(set(test_df["run_id"]))
    assert not overlap, f"LEAKAGE DETECTED in public run_id overlap: {list(overlap)[:5]}"

    dev_out = dev_dir / "public_dev.csv"
    test_out = test_dir / "public_locked_test.csv"
    dev_df.to_csv(dev_out, index=False)
    test_df.to_csv(test_out, index=False)

    return {
        "dev_rows": int(len(dev_df)),
        "dev_runs": int(dev_df["run_id"].nunique()),
        "test_rows": int(len(test_df)),
        "test_runs": int(test_df["run_id"].nunique()),
        "test_sha256": sha256_file(test_out),
        "test_label_counts": test_df["label"].value_counts().to_dict(),
    }


def lock_virtax(virtax_csv: Path, dev_dir: Path, test_dir: Path) -> dict:
    df = pd.read_csv(virtax_csv)
    test_mask = df["run_id"].astype(str).str.startswith("testlock_")
    dev_df = df[~test_mask].copy()
    test_df = df[test_mask].copy()

    assert len(test_df) > 0, "No `testlock_*` runs found in virtax CSV!"
    assert len(dev_df) > 0, "No dev runs found in virtax CSV!"

    overlap_runs = set(dev_df["run_id"]).intersection(set(test_df["run_id"]))
    assert not overlap_runs, f"LEAKAGE DETECTED in virtax run_id overlap: {overlap_runs}"
    if "machine_id" in df.columns:
        overlap_mids = set(dev_df["machine_id"]).intersection(set(test_df["machine_id"]))
        assert not overlap_mids, f"LEAKAGE DETECTED in virtax machine_id overlap: {overlap_mids}"

    dev_out = dev_dir / "virtax_dev.csv"
    test_out = test_dir / "virtax_locked_test.csv"
    dev_df.to_csv(dev_out, index=False)
    test_df.to_csv(test_out, index=False)

    return {
        "dev_rows": int(len(dev_df)),
        "dev_runs": int(dev_df["run_id"].nunique()),
        "test_rows": int(len(test_df)),
        "test_runs": int(test_df["run_id"].nunique()),
        "test_sha256": sha256_file(test_out),
        "test_label_counts": test_df["label"].value_counts().to_dict(),
    }


def main():
    ap = argparse.ArgumentParser(description="Lock dev vs locked_test datasets with zero leakage")
    ap.add_argument("--virtax-csv", type=Path, default=None)
    ap.add_argument("--public-csv", type=Path, default=None)
    ap.add_argument("--dev-dir", type=Path, default=Path("ml/data/dev"))
    ap.add_argument("--test-dir", type=Path, default=Path("ml/data/locked_test"))
    args = ap.parse_args()

    args.dev_dir.mkdir(parents=True, exist_ok=True)
    args.test_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = args.test_dir / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}

    if args.public_csv and args.public_csv.exists():
        manifest["public"] = lock_public(args.public_csv, args.dev_dir, args.test_dir)
        print("[lock_splits] Locked public:", json.dumps(manifest["public"], indent=2))

    if args.virtax_csv and args.virtax_csv.exists():
        manifest["virtax"] = lock_virtax(args.virtax_csv, args.dev_dir, args.test_dir)
        print("[lock_splits] Locked virtax:", json.dumps(manifest["virtax"], indent=2))

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"[lock_splits] Manifest saved to {manifest_path}")


if __name__ == "__main__":
    main()

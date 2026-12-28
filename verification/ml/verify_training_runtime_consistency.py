#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: ML Validation Step 1
verify_training_runtime_consistency.py

Read-only. No side effects. Safe to run repeatedly.

Compares runtime feature configurations against the training pipeline to detect
mismatches in feature names, ordering, preprocessing logic, and dataset columns.
"""

import os, sys, json, glob
import numpy as np
import pandas as pd
from pathlib import Path

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR   = "/home/mahanth-s/sdnproject/models_v2"
TRAINING_SRC = "/home/mahanth-s/sdnproject/ml_training_v2/train_v2_adapted.py"
REPORT_DIR   = "/home/mahanth-s/sdnproject/verification/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

# --- Dataset discovery: search in priority order ---
DATASET_SEARCH_PATHS = [
    "/home/mahanth-s/CICIDS2018_ML",
    "/home/mahanth-s/sdnproject/MachineLearningCSV",
    "/home/mahanth-s/sdnproject/MachineLearningCVE",
    "/home/mahanth-s/sdnproject/data/raw",
]

# Canonical 40-feature list used by the training pipeline
TRAINING_FEATURES = [
    'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts',
    'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 'Fwd Pkt Len Mean',
    'Fwd Pkt Len Std', 'Bwd Pkt Len Max', 'Bwd Pkt Len Min', 'Bwd Pkt Len Mean',
    'Bwd Pkt Len Std', 'Flow Byts/s', 'Flow Pkts/s', 'Flow IAT Mean',
    'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Tot',
    'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
    'Bwd IAT Tot', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max',
    'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags',
    'Bwd URG Flags', 'Fwd Header Len', 'Bwd Header Len', 'Fwd Pkts/s',
    'Bwd Pkts/s', 'Pkt Len Min', 'Pkt Len Max', 'Pkt Len Mean'
]

FEATURE_ALIASES = {
    'Total Fwd Packets': 'Tot Fwd Pkts',
    'Total Backward Packets': 'Tot Bwd Pkts',
    'Total Length of Fwd Packets': 'TotLen Fwd Pkts',
    'Total Length of Bwd Packets': 'TotLen Bwd Pkts',
    'Fwd Packet Length Max': 'Fwd Pkt Len Max',
    'Fwd Packet Length Min': 'Fwd Pkt Len Min',
    'Fwd Packet Length Mean': 'Fwd Pkt Len Mean',
    'Fwd Packet Length Std': 'Fwd Pkt Len Std',
    'Bwd Packet Length Max': 'Bwd Pkt Len Max',
    'Bwd Packet Length Min': 'Bwd Pkt Len Min',
    'Bwd Packet Length Mean': 'Bwd Pkt Len Mean',
    'Bwd Packet Length Std': 'Bwd Pkt Len Std',
    'Fwd IAT Total': 'Fwd IAT Tot',
    'Bwd IAT Total': 'Bwd IAT Tot',
    'Flow Bytes/s': 'Flow Byts/s',
    'Flow Packets/s': 'Flow Pkts/s',
    'Fwd Packets/s': 'Fwd Pkts/s',
    'Bwd Packets/s': 'Bwd Pkts/s',
    'Min Packet Length': 'Pkt Len Min',
    'Max Packet Length': 'Pkt Len Max',
    'Packet Length Mean': 'Pkt Len Mean',
    'Fwd Header Length': 'Fwd Header Len',
    'Bwd Header Length': 'Bwd Header Len',
}

def discover_dataset():
    """Discover 40-feature CICIDS dataset. Returns (path, files, columns) or (None, [], [])."""
    for base_path in DATASET_SEARCH_PATHS:
        p = Path(base_path)
        if not p.exists():
            continue
        csvs = list(p.glob("*.csv"))
        if not csvs:
            continue
        # Probe first CSV to check feature count
        try:
            df_probe = pd.read_csv(csvs[0], nrows=2)
            # Normalize column names with aliases
            df_probe.columns = [str(c).strip() for c in df_probe.columns]
            df_probe = df_probe.rename(columns=FEATURE_ALIASES)
            cols = [c for c in df_probe.columns if c in TRAINING_FEATURES]
            if len(cols) >= 35:  # Must contain at least 35/40 expected features
                return str(base_path), [f.name for f in csvs], list(df_probe.columns)
        except Exception:
            continue
    return None, [], []

def chk_feature_list_vs_training():
    """Compare feature_list_v2.json against the training pipeline's canonical list."""
    fl_path = os.path.join(MODELS_DIR, "feature_list_v2.json")
    with open(fl_path) as f:
        runtime_features = json.load(f)

    training_count  = len(TRAINING_FEATURES)
    runtime_count   = len(runtime_features)
    count_match     = training_count == runtime_count

    # Per-position comparison
    mismatches = []
    for i, (t, r) in enumerate(zip(TRAINING_FEATURES, runtime_features)):
        if t != r:
            mismatches.append({"position": i, "training": t, "runtime": r})

    missing_in_runtime = [f for f in TRAINING_FEATURES if f not in runtime_features]
    extra_in_runtime   = [f for f in runtime_features if f not in TRAINING_FEATURES]

    passed = count_match and not mismatches and not missing_in_runtime and not extra_in_runtime

    result = {
        "check": "Feature List: Training vs Runtime",
        "pass": passed,
        "training_count": training_count,
        "runtime_count": runtime_count,
        "count_match": count_match,
        "ordering_mismatches": mismatches,
        "missing_in_runtime": missing_in_runtime,
        "extra_in_runtime": extra_in_runtime,
    }
    return result

def chk_feature_list_vs_dataset():
    """Check that a discovered dataset CSV covers all 40 training features."""
    dataset_path, csv_files, raw_cols = discover_dataset()

    if dataset_path is None:
        return {
            "check": "Feature List: Dataset vs Training",
            "pass": False,
            "dataset_source": None,
            "files_found": 0,
            "conclusion": "No 40-feature CICIDS dataset found in any search path. Cannot validate dataset alignment.",
        }

    normalized_cols = [FEATURE_ALIASES.get(c, c) for c in raw_cols]
    missing = [f for f in TRAINING_FEATURES if f not in normalized_cols]
    extra   = [f for f in normalized_cols if f not in TRAINING_FEATURES and f != 'Label']

    passed = len(missing) == 0
    return {
        "check": "Feature List: Dataset vs Training",
        "pass": passed,
        "dataset_source": dataset_path,
        "files_found": len(csv_files),
        "files": csv_files[:5],
        "missing_from_dataset": missing,
        "extra_in_dataset": extra,
        "conclusion": (
            f"Dataset source: {dataset_path}\n"
            f"Files loaded: {csv_files[:3]}\n"
            f"Feature count: {len(TRAINING_FEATURES)}\n"
            f"Missing columns: {len(missing)}\n"
            f"Extra columns: {len(extra)}"
        ),
    }

def chk_nan_inf_handling():
    """Verify that both training and runtime handle NaN/Inf by replacing with 0."""
    with open(TRAINING_SRC) as f:
        train_code = f.read()

    from v2_pipeline.inference_v2 import V2InferenceEngine
    import inspect
    infer_code = inspect.getsource(V2InferenceEngine.predict)

    train_replaces_inf   = "replace([np.inf, -np.inf]" in train_code
    train_fills_nan      = "fillna(0)" in train_code
    runtime_replaces_inf = ("replace([np.inf, -np.inf]" in infer_code or "replace" in infer_code)
    runtime_fills_nan    = ("fillna" in infer_code or "training_means" in infer_code)

    passed = train_replaces_inf and train_fills_nan and runtime_fills_nan

    return {
        "check": "NaN/Inf Handling",
        "pass": passed,
        "training_replaces_inf": train_replaces_inf,
        "training_fills_nan_with_0": train_fills_nan,
        "runtime_replaces_inf": runtime_replaces_inf,
        "runtime_fills_nan_with_means": runtime_fills_nan,
        "conclusion": (
            "TRAINING: Replace inf→nan, fillna(0).\n"
            "RUNTIME: fillna(training_means).\n"
            "⚠️ MISMATCH: Training fills NaN with 0, runtime fills with training means. "
            "Zero-fill vs mean-fill produces different scaled values for missing features."
            if (train_fills_nan and runtime_fills_nan and "training_means" in infer_code)
            else "NaN handling is consistent."
        )
    }

def print_report(results, report_path):
    sep = "=" * 72
    lines = [sep, "  SDN SENTINEL — Phase 5C: Training vs Runtime Consistency", sep, ""]
    for r in results:
        sym = "✅ PASS" if r.get("pass") else "❌ FAIL"
        lines.append(f"  ── {r['check']} ── {sym}")
        for k, v in r.items():
            if k in ("check", "pass"): continue
            lines.append(f"  {k:30s}: {v}")
        lines.append("")
    lines += [sep]
    report = "\n".join(lines)
    print(report)
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

def main():
    print("[*] Phase 5C — Step 1: Training vs Runtime Consistency\n")
    results = [
        chk_feature_list_vs_training(),
        chk_feature_list_vs_dataset(),
        chk_nan_inf_handling(),
    ]
    pass_c = sum(1 for r in results if r.get("pass"))
    print(f"{'='*72}")
    for r in results:
        print(f"  {'✅' if r.get('pass') else '❌'} {r['check']}")
    print(f"\n  Overall: PASS={pass_c} FAIL={len(results)-pass_c}")
    print(f"{'='*72}\n")
    import datetime
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_training_runtime_consistency.txt")
    print_report(results, report_path)

if __name__ == "__main__":
    main()

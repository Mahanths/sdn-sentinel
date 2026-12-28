#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: ML Validation Step 5
verify_feature_distribution.py

Read-only. Compares the distribution of runtime flow features
against the training-time distribution embedded in the StandardScaler.

A large deviation (e.g., mean deviation > 50%) strongly suggests a
preprocessing mismatch (e.g., wrong units) rather than a model accuracy problem.
"""

import os, sys, json, datetime
import numpy as np
import pandas as pd
import joblib
from pathlib import Path

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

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

# Synthetic runtime DoS vector (as sent by verify_feature_vector.py to the API)
N_FWD = 1000
DURATION_S = 0.5
PKT_SIZE = 64
RUNTIME_DOS_SAMPLE = {f: 0.0 for f in TRAINING_FEATURES}
RUNTIME_DOS_SAMPLE.update({
    "Flow Duration":    DURATION_S * 1e6,
    "Tot Fwd Pkts":     N_FWD,
    "Tot Bwd Pkts":     0.0,
    "TotLen Fwd Pkts":  N_FWD * PKT_SIZE,
    "Flow Pkts/s":      N_FWD / DURATION_S,
    "Flow Byts/s":      (N_FWD * PKT_SIZE) / DURATION_S,
    "Fwd Pkts/s":       N_FWD / DURATION_S,
    "Fwd Pkt Len Max":  PKT_SIZE,
    "Fwd Pkt Len Min":  PKT_SIZE,
    "Fwd Pkt Len Mean": PKT_SIZE,
    "Fwd Header Len":   20 * N_FWD,
    "Pkt Len Min":      PKT_SIZE,
    "Pkt Len Max":      PKT_SIZE,
    "Pkt Len Mean":     PKT_SIZE,
})

def main():
    print("[*] Phase 5C — Step 5: Feature Distribution Comparison\n")
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_feature_distribution.txt")

    scaler = joblib.load(Path(MODELS_DIR) / "scaler_v2.pkl")
    training_means = dict(zip(TRAINING_FEATURES, scaler.mean_))
    training_stds  = dict(zip(TRAINING_FEATURES, np.sqrt(scaler.var_)))

    sep = "=" * 90
    lines = [
        sep,
        "  SDN SENTINEL — Phase 5C: Feature Distribution Comparison",
        "  (Training Scaler means vs Runtime DoS sample values)",
        sep,
        "",
        f"  {'Feature':<30} {'Training Mean':>15} {'Runtime Value':>15} {'% Deviation':>14} {'Status':>8}",
        "  " + "-" * 84,
    ]

    large_deviations = []
    for feat in TRAINING_FEATURES:
        train_mean = training_means.get(feat, 0.0)
        runtime_val = RUNTIME_DOS_SAMPLE.get(feat, 0.0)
        train_std = training_stds.get(feat, 1.0)

        # Compute deviation relative to training std (z-score)
        if train_std > 1e-6:
            z_score = abs(runtime_val - train_mean) / train_std
        else:
            z_score = abs(runtime_val - train_mean)

        # Flag if runtime value is more than 3 std-devs from training mean
        flagged = z_score > 3.0

        if train_mean != 0:
            pct_dev = abs(runtime_val - train_mean) / (abs(train_mean) + 1e-9) * 100
        else:
            pct_dev = 0.0 if runtime_val == 0 else 999.9

        status = "❌ DRIFT" if flagged else "✅ OK"
        lines.append(
            f"  {feat:<30} {train_mean:>15.2f} {runtime_val:>15.2f} {pct_dev:>13.1f}% {status:>8}"
        )
        if flagged:
            large_deviations.append({
                "feature": feat,
                "training_mean": train_mean,
                "training_std": train_std,
                "runtime_value": runtime_val,
                "z_score": z_score,
                "pct_deviation": pct_dev,
            })

    lines += [
        "",
        sep,
        f"  Total Features: {len(TRAINING_FEATURES)}",
        f"  Large Deviations (z > 3σ): {len(large_deviations)}",
        "",
    ]

    if large_deviations:
        lines.append("  ── Flagged Features ──")
        for d in large_deviations:
            lines.append(
                f"  {d['feature']}: training_mean={d['training_mean']:.2f}, "
                f"runtime={d['runtime_value']:.2f}, z-score={d['z_score']:.1f}σ"
            )
    else:
        lines.append("  No large deviations detected.")

    lines += [
        "",
        "  ── Interpretation ──",
        "  If many features deviate by >3σ, the runtime values may use wrong units",
        "  (e.g., bytes vs bits, seconds vs microseconds) compared to the training data.",
        sep,
    ]

    report = "\n".join(lines)
    print(report)
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

if __name__ == "__main__":
    main()

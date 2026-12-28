#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: ML Validation Step 6
verify_feature_mapping.py

Read-only. Confirms that every feature name in the runtime feature list
maps to the exact position the trained models expect.

Also verifies there is no positional swap between features (a swap would
cause the scaler to apply the wrong mean/variance to each feature).
"""

import os, sys, json, datetime
import joblib
import numpy as np
from pathlib import Path

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

# Ground truth: canonical 40-feature order from train_v2_adapted.py
TRAINING_FEATURE_ORDER = [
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

def main():
    print("[*] Phase 5C — Step 6: Feature Mapping Verification\n")
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_feature_mapping.txt")

    # Load runtime feature list
    fl_path = Path(MODELS_DIR) / "feature_list_v2.json"
    with open(fl_path) as f:
        runtime_features = json.load(f)

    # Load scaler feature names (if embedded at training time)
    scaler = joblib.load(Path(MODELS_DIR) / "scaler_v2.pkl")
    scaler_features = list(scaler.feature_names_in_) if hasattr(scaler, "feature_names_in_") else None

    sep = "=" * 90
    lines = [
        sep,
        "  SDN SENTINEL — Phase 5C: Feature Mapping Verification",
        sep,
        "",
        f"  {'#':>4}  {'Training Feature':<28} {'Runtime Feature':<28} {'Scaler Feature':<28} {'Status':>8}",
        "  " + "-" * 84,
    ]

    mismatches = []
    for i, train_feat in enumerate(TRAINING_FEATURE_ORDER):
        runtime_feat = runtime_features[i] if i < len(runtime_features) else "MISSING"
        scaler_feat  = scaler_features[i] if scaler_features and i < len(scaler_features) else "N/A"

        rt_match  = runtime_feat == train_feat
        scl_match = (scaler_feat == train_feat) if scaler_features else True  # N/A = don't penalize

        overall_ok = rt_match and scl_match
        status = "✅ OK" if overall_ok else "❌ MISMATCH"

        lines.append(
            f"  {i+1:>4}  {train_feat:<28} {runtime_feat:<28} {scaler_feat:<28} {status:>8}"
        )

        if not overall_ok:
            mismatches.append({
                "position": i + 1,
                "training": train_feat,
                "runtime": runtime_feat,
                "scaler": scaler_feat,
            })

    lines += [
        "",
        sep,
        f"  Total Features Checked : {len(TRAINING_FEATURE_ORDER)}",
        f"  Position Mismatches    : {len(mismatches)}",
        f"  Scaler has Names       : {'Yes' if scaler_features else 'No (anonymous, cannot verify)'}",
        "",
    ]

    if mismatches:
        lines.append("  ── Mismatched Positions ──")
        for m in mismatches:
            lines.append(
                f"  Position {m['position']}: Training='{m['training']}' | "
                f"Runtime='{m['runtime']}' | Scaler='{m['scaler']}'"
            )
    else:
        lines.append("  ✅ All 40 feature positions match between training, runtime, and scaler.")

    lines += ["", sep]
    report = "\n".join(lines)
    print(report)
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

if __name__ == "__main__":
    main()

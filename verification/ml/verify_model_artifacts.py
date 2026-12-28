#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: ML Validation Step 2
verify_model_artifacts.py

Read-only. Verifies integrity, version, and dimension of all runtime model artifacts.
"""

import os, sys, json, hashlib, pickle, datetime
import joblib
import numpy as np
from pathlib import Path

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

ARTIFACTS = [
    "isolation_forest_v2.pkl",
    "xgboost_model_v2.pkl",
    "scaler_v2.pkl",
    "label_encoder_v2.pkl",
    "feature_list_v2.json",
]

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def chk_artifacts_present():
    results = {}
    all_ok = True
    for name in ARTIFACTS:
        p = Path(MODELS_DIR) / name
        exists = p.exists()
        size_kb = p.stat().st_size // 1024 if exists else 0
        mtime = datetime.datetime.fromtimestamp(p.stat().st_mtime).isoformat() if exists else None
        checksum = sha256(str(p)) if exists else None
        results[name] = {"exists": exists, "size_kb": size_kb, "modified": mtime, "sha256": checksum[:16] + "..." if checksum else None}
        if not exists:
            all_ok = False
    return {"check": "Artifact Files Present", "pass": all_ok, "artifacts": results}

def chk_scaler_dimensions():
    """Verify the scaler was fitted on 40 features."""
    scaler = joblib.load(Path(MODELS_DIR) / "scaler_v2.pkl")
    n_features = scaler.n_features_in_
    has_names = hasattr(scaler, "feature_names_in_")
    names = list(scaler.feature_names_in_) if has_names else None
    passed = n_features == 40
    return {
        "check": "Scaler Feature Dimension",
        "pass": passed,
        "scaler_n_features": n_features,
        "expected_n_features": 40,
        "has_feature_names": has_names,
        "feature_names_sample": names[:5] if names else None,
        "conclusion": (
            f"Scaler was fitted on {n_features} features. "
            + ("✅ Matches runtime expectation of 40." if passed
               else f"❌ MISMATCH: runtime expects 40 but scaler has {n_features}.")
        )
    }

def chk_iso_forest_dimensions():
    """Verify Isolation Forest was fitted on 40 features."""
    iso = joblib.load(Path(MODELS_DIR) / "isolation_forest_v2.pkl")
    n_features = iso.n_features_in_
    has_names = hasattr(iso, "feature_names_in_")
    passed = n_features == 40
    return {
        "check": "Isolation Forest Feature Dimension",
        "pass": passed,
        "iso_n_features": n_features,
        "expected": 40,
        "has_feature_names": has_names,
        "conclusion": (
            f"Isolation Forest fitted on {n_features} features. "
            + ("✅ Match." if passed else f"❌ MISMATCH with runtime (expects 40).")
        )
    }

def chk_xgboost_dimensions():
    """Verify XGBoost was fitted on 41 features (40 + IF anomaly score)."""
    with open(Path(MODELS_DIR) / "xgboost_model_v2.pkl", "rb") as f:
        xgb = pickle.load(f)
    n_features = xgb.n_features_in_
    classes = list(xgb.classes_) if hasattr(xgb, "classes_") else None
    # Training pipeline stacks 40 scaled features + 1 IF score = 41
    passed = n_features == 41
    return {
        "check": "XGBoost Feature Dimension (should be 41 = 40 + IF score)",
        "pass": passed,
        "xgb_n_features": n_features,
        "expected": 41,
        "classes": classes,
        "conclusion": (
            f"XGBoost expects {n_features} features. "
            + (f"✅ Correct (40 raw + 1 IF score)." if passed
               else f"⚠️ Unexpected dimension. Expected 41 = 40 raw + 1 IF anomaly score column.")
            + f" Classes: {classes}"
        )
    }

def chk_label_encoder():
    """Read the label encoder classes."""
    with open(Path(MODELS_DIR) / "label_encoder_v2.pkl", "rb") as f:
        le = pickle.load(f)
    classes = list(le.classes_)
    has_benign = "Benign" in classes
    return {
        "check": "Label Encoder Classes",
        "pass": has_benign,
        "classes": classes,
        "n_classes": len(classes),
        "conclusion": f"Encoder supports {len(classes)} classes: {classes}. {'Benign present.' if has_benign else '❌ Benign not found.'}"
    }

def chk_metrics_metadata():
    """Read training metrics from metrics_v2.json."""
    metrics_path = Path(MODELS_DIR) / "metrics_v2.json"
    if not metrics_path.exists():
        return {"check": "Training Metrics", "pass": False, "conclusion": "metrics_v2.json not found."}
    with open(metrics_path) as f:
        metrics = json.load(f)
    return {
        "check": "Training Metrics (metrics_v2.json)",
        "pass": True,
        "metrics": metrics,
        "conclusion": str(metrics)
    }

def print_report(results, report_path):
    sep = "=" * 72
    lines = [sep, "  SDN SENTINEL — Phase 5C: Model Artifact Verification", sep, ""]
    for r in results:
        sym = "✅ PASS" if r.get("pass") else "❌ FAIL"
        lines.append(f"  ── {r['check']} ── {sym}")
        for k, v in r.items():
            if k in ("check", "pass"): continue
            lines.append(f"  {k:35s}: {v}")
        lines.append("")
    lines += [sep]
    report = "\n".join(str(l) for l in lines)
    print(report)
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

def main():
    print("[*] Phase 5C — Step 2: Model Artifact Verification\n")
    results = [
        chk_artifacts_present(),
        chk_scaler_dimensions(),
        chk_iso_forest_dimensions(),
        chk_xgboost_dimensions(),
        chk_label_encoder(),
        chk_metrics_metadata(),
    ]
    pass_c = sum(1 for r in results if r.get("pass"))
    for r in results:
        print(f"  {'✅' if r.get('pass') else '❌'} {r['check']}")
    print(f"\n  Overall: PASS={pass_c} FAIL={len(results)-pass_c}")
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_model_artifacts.txt")
    print_report(results, report_path)

if __name__ == "__main__":
    main()

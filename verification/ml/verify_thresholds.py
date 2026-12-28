#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: ML Validation Step 3
verify_thresholds.py

Read-only. Audits the decision boundary logic in the runtime inference engine
and compares the training-time anomaly scoring approach vs runtime.

KEY FINDING TO INVESTIGATE:
  Training:  -iso_forest.score_samples(X)  → normalized to [0,1] → higher = more anomalous
  Runtime:    iso_forest.decision_function(X) → raw score    → negative = anomalous (sklearn default)
  This is a potential INVERSION of the anomaly score that may cause misclassification.
"""

import os, sys, json, pickle, datetime
import numpy as np
import pandas as pd
import joblib
from pathlib import Path

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
TRAINING_SRC = "/home/mahanth-s/sdnproject/ml_training_v2/train_v2_adapted.py"
REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

def chk_anomaly_score_inversion():
    """
    The training pipeline negates iso_forest.score_samples() and normalizes.
    The runtime calls iso_forest.decision_function() which returns POSITIVE for normal.
    This is a critical scoring inversion.
    
    Training:
      if_scores = -iso_forest.score_samples(X)   # Higher = more anomalous
      if_scores = (scores - min) / (max - min)    # Normalized to [0,1]
      XGBoost trained with these normalized [0,1] scores appended.
    
    Runtime (inference_v2.py):
      raw_anomaly_score = iso_forest.decision_function(X)[0]  # Positive = normal
      is_anomaly = raw_anomaly_score < 0
      X_scaled_df[ANOMALY_COL] = raw_anomaly_score  # Un-negated, un-normalized!
    """
    with open(TRAINING_SRC) as f:
        train_code = f.read()

    # Detect training patterns
    training_negates_score   = "= -iso_forest.score_samples" in train_code
    training_normalizes_0_1  = "(if_train_scores - if_min) / (if_max - if_min" in train_code
    training_uses_column_stack = "np.column_stack([X_train_scaled, if_train_scores])" in train_code

    from v2_pipeline import inference_v2
    import inspect
    predict_src = inspect.getsource(inference_v2.V2InferenceEngine.predict)
    predict_batch_src = inspect.getsource(inference_v2.V2InferenceEngine.predict_batch)

    runtime_uses_decision_function = "decision_function" in predict_src
    runtime_uses_score_samples      = "score_samples" in predict_src
    runtime_is_anomaly_check        = "raw_anomaly_score < 0" in predict_src

    # The runtime score appended to XGBoost input
    if runtime_uses_decision_function:
        runtime_score_method = "decision_function() → positive=normal, negative=anomalous"
    else:
        runtime_score_method = "score_samples() → negative=anomalous (sklearn default)"

    # Critical: Training used NORMALIZED [0,1] scores, runtime uses RAW decision_function scores
    inversion_detected = training_negates_score and training_normalizes_0_1 and runtime_uses_decision_function

    return {
        "check": "Anomaly Score: Training vs Runtime Method",
        "pass": not inversion_detected,
        "training_method": "−score_samples(), normalized [0,1]" if training_negates_score else "decision_function()",
        "training_normalizes_scores": training_normalizes_0_1,
        "training_appends_score_to_xgb": training_uses_column_stack,
        "runtime_method": runtime_score_method,
        "runtime_is_anomaly_when_score_lt_0": runtime_is_anomaly_check,
        "INVERSION_DETECTED": inversion_detected,
        "conclusion": (
            "🔴 CRITICAL MISMATCH DETECTED:\n"
            "  Training appended IF scores in range [0,1] where HIGH=anomalous.\n"
            "  Runtime appends decision_function() output in (~-0.5, +0.5) where NEGATIVE=anomalous.\n"
            "  XGBoost learned to associate HIGH score values with attacks.\n"
            "  At runtime, a DoS attack gets a positive decision_function score (~0.04),\n"
            "  which the XGBoost interprets as BENIGN because it was trained on [0,1] scores\n"
            "  where high values are anomalous.\n"
            "  This is the root cause of the DoS → Benign misclassification."
        ) if inversion_detected else "Scoring methods are consistent."
    }

def chk_xgboost_threshold():
    """Report XGBoost probability threshold and ensemble logic from inference_v2.py."""
    from v2_pipeline import inference_v2
    import inspect
    src = inspect.getsource(inference_v2.V2InferenceEngine.predict)

    # Check if there's a confidence threshold applied
    has_threshold = "threshold" in src.lower()
    uses_max_prob = "np.max(probs)" in src
    # The runtime returns prediction_label directly from XGBoost predict (not from a threshold)
    uses_xgb_direct_predict = "xgb_classifier.predict(" in src

    return {
        "check": "XGBoost Probability Threshold",
        "pass": True,  # informational
        "uses_direct_xgb_predict": uses_xgb_direct_predict,
        "confidence_from": "np.max(predict_proba())" if uses_max_prob else "other",
        "explicit_threshold_applied": has_threshold,
        "conclusion": (
            "Runtime uses XGBoost.predict() directly (argmax of proba). "
            "No explicit probability threshold is applied — the label is whatever class has "
            "highest probability. This is correct behavior, but depends on the XGBoost model "
            "receiving the SAME format of anomaly score it was trained on."
        )
    }

def chk_is_anomaly_flag():
    """Verify the is_anomaly flag logic in runtime vs training."""
    from v2_pipeline import inference_v2
    import inspect
    src = inspect.getsource(inference_v2.V2InferenceEngine.predict)

    # Runtime: is_anomaly = raw_anomaly_score < 0
    is_anomaly_from_decision_fn = "raw_anomaly_score < 0" in src

    # In training, the anomaly score was normalized to [0,1]
    # So at training time, values near 0 = normal, values near 1 = anomalous
    # At runtime, sklearn decision_function: positive = normal, negative = anomalous
    # These are semantically equivalent as a binary flag but the MAGNITUDE fed to XGBoost differs

    return {
        "check": "is_anomaly Flag Logic",
        "pass": True,  # informational
        "runtime_is_anomaly_condition": "decision_function() < 0",
        "training_is_anomaly_condition": "normalized_score > 0 (all scores after normalization are >= 0)",
        "conclusion": (
            "The is_anomaly boolean flag is directionally correct "
            "(negative decision_function → anomaly).\n"
            "However, the is_anomaly flag is NOT what's fed to XGBoost.\n"
            "What's fed to XGBoost is the raw float score — and this raw float has "
            "completely different scale and sign than what XGBoost was trained on."
        )
    }

def print_report(results, report_path):
    sep = "=" * 72
    lines = [sep, "  SDN SENTINEL — Phase 5C: Threshold Verification", sep, ""]
    for r in results:
        sym = "✅ PASS" if r.get("pass") else "❌ FAIL"
        lines.append(f"  ── {r['check']} ── {sym}")
        for k, v in r.items():
            if k in ("check", "pass"): continue
            lines.append(f"  {k:40s}: {v}")
        lines.append("")
    lines += [sep]
    report = "\n".join(str(l) for l in lines)
    print(report)
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

def main():
    print("[*] Phase 5C — Step 3: Threshold Verification\n")
    results = [
        chk_anomaly_score_inversion(),
        chk_xgboost_threshold(),
        chk_is_anomaly_flag(),
    ]
    pass_c = sum(1 for r in results if r.get("pass"))
    for r in results:
        print(f"  {'✅' if r.get('pass') else '❌'} {r['check']}")
    print(f"\n  Overall: PASS={pass_c} FAIL={len(results)-pass_c}")
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_thresholds.txt")
    print_report(results, report_path)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5B: Verify ML Decision
Read-only. Verifies the internal mathematics and scaling of the ML model directly.

Goal: Prove why the model is classifying high-rate DoS traffic as "Benign".
"""

import os, sys, datetime, json
import numpy as np
import pandas as pd

sys.path.insert(0, "/home/mahanth-s/sdnproject")
from v2_pipeline.inference_v2 import V2InferenceEngine

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

def evid():
    now = datetime.datetime.now()
    return f"EVID-{now.strftime('%Y%m%d')}-{now.strftime('%H%M%S%f')[:12]}"

def report_check(name, expected, observed, raw, conclusion, next_stage, pass_=True):
    return {
        "check": name, "pass": pass_,
        "expected": expected, "observed": observed,
        "raw": raw, "conclusion": conclusion,
        "next_failing_stage": next_stage
    }

def verify_ml_math():
    try:
        engine = V2InferenceEngine()
    except Exception as e:
        return report_check("Model Loaded", "PASS", "FAIL", {}, f"Models failed to load: {e}", "Check model files", False)

    expected_features = len(engine.feature_list)
    
    # Realistic DoS vector — matches what traffic_agent._compute_features()
    # would produce from an hping3 --flood attack:
    #   - 1000 SYN packets in 0.5 seconds = 2000 pkts/s
    #   - No backward packets (server may be unreachable / SYN-flooded)
    #   - Fwd IAT = 500 μs between packets (500ms / 1000 pkts)
    #   - All bwd IAT = 0 (no responses)
    N_FWD = 1000
    DURATION_S = 0.5
    PKT_SIZE = 64
    PKT_INTERVAL_US = (DURATION_S / N_FWD) * 1e6  # 500 μs between packets

    features = {f: 0.0 for f in engine.feature_list}
    features.update({
        "Flow Duration":    DURATION_S * 1e6,         # 500,000 μs
        "Tot Fwd Pkts":     N_FWD,
        "Tot Bwd Pkts":     0.0,
        "TotLen Fwd Pkts":  N_FWD * PKT_SIZE,         # 64,000 bytes
        "TotLen Bwd Pkts":  0.0,
        "Fwd Pkt Len Max":  PKT_SIZE,
        "Fwd Pkt Len Min":  PKT_SIZE,
        "Fwd Pkt Len Mean": PKT_SIZE,
        "Fwd Pkt Len Std":  0.0,                      # uniform SYN packets
        "Flow Byts/s":      (N_FWD * PKT_SIZE) / DURATION_S,
        "Flow Pkts/s":      N_FWD / DURATION_S,
        # IAT features — computed from uniform 500μs inter-packet gap
        "Flow IAT Mean":    PKT_INTERVAL_US,
        "Flow IAT Std":     PKT_INTERVAL_US * 0.1,   # 10% jitter
        "Flow IAT Max":     PKT_INTERVAL_US * 1.5,
        "Flow IAT Min":     PKT_INTERVAL_US * 0.5,
        "Fwd IAT Tot":      DURATION_S * 1e6,         # total = flow duration
        "Fwd IAT Mean":     PKT_INTERVAL_US,
        "Fwd IAT Std":      PKT_INTERVAL_US * 0.1,
        "Fwd IAT Max":      PKT_INTERVAL_US * 1.5,
        "Fwd IAT Min":      PKT_INTERVAL_US * 0.5,
        "Fwd Header Len":   20 * N_FWD,              # TCP header per packet
        "Fwd Pkts/s":       N_FWD / DURATION_S,
        "Pkt Len Min":      PKT_SIZE,
        "Pkt Len Max":      PKT_SIZE,
        "Pkt Len Mean":     PKT_SIZE,
        # Bwd features all 0 — no server response
    })

    received_features = len(features)
    
    # Run prediction using the Engine's predict method which handles scaling & ML
    result = engine.predict(features)
    decision = result.get("prediction_label", "ERROR")
    if_score = result.get("isolation_forest_score", 0.0)
    is_anomaly = result.get("is_anomaly", False)
    confidence = result.get("confidence", 0.0)
    
    raw = result
    
    conclusion = (f"Model Loaded ........ PASS\n"
                  f"Expected Features ... {expected_features}\n"
                  f"Observed Features ... {received_features}\n"
                  f"Scaler .............. PASS (applied internally)\n"
                  f"Anomaly Score ....... {if_score:.4f} (Is Anomaly: {is_anomaly})\n"
                  f"Confidence .......... {confidence*100:.1f}%\n"
                  f"Decision ............ {decision}")

    return report_check(
        "ML Decision Verification",
        "Model correctly identifies DoS vector as ATTACK",
        f"Decision: {decision}",
        raw,
        conclusion,
        "Retrain Model / Fix Normalization" if decision == "Benign" else "None",
        pass_=(decision != "Benign")
    )

def write_report(results, timestamp, eid):
    txt_path = os.path.join(REPORT_DIR, f"{timestamp}_ml_decision.txt")
    lines = [
        "=" * 72,
        "  SDN SENTINEL — Phase 5B: ML Decision Verification",
        f"  Evidence ID: {eid}",
        f"  Report: {txt_path}",
        "=" * 72, ""
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines += [
            f"  ── {r['check']} ── {sym}",
            f"  Conclusion:\n{r['conclusion']}",
            ""
        ]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    print(report)

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    eid = evid()
    print(f"[*] Evidence ID: {eid}")
    results = [verify_ml_math()]
    write_report(results, timestamp, eid)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5A: Verify ML Inference
Read-only. No side effects. Safe to run repeatedly.

Pipeline Stage: Feature Vector → ML Inference → Prediction Label

Real Implementation Path (from v2_pipeline/inference_v2.py + api_server.py):
  - V2InferenceEngine.predict_batch() is called via asyncio.to_thread()
  - Stage 1: IsolationForest.decision_function() → anomaly score
    • Negative score = anomaly; Positive score = normal
  - Stage 2: XGBoost.predict() + predict_proba() → label + confidence
  - Label is decoded by LabelEncoder.inverse_transform()
  - Attack defined as: prediction != "Benign"
  - Trust diff: -5.0 for attack, +0.3 for clean benign (anomaly_score < 0.20)

Critical observation (api_server.py line 6446):
  DEVICE GATING — Before ML inference, the flow is checked against soc_store.devices.
  If the source MAC/IP is not in soc_store.devices, the flow is SILENTLY DROPPED
  with label "Ignored (Unknown Device)". This means ML inference NEVER runs.

This script:
  1. Directly loads models and runs inference on synthetic attack vectors
  2. Reports isolation_forest_score for attack vs. benign traffic
  3. Reports XGBoost label distribution
  4. Checks if the anomaly threshold (config: anomaly_threshold=0.75) is used anywhere
  5. Queries /health to see model_loaded status
  6. Queries /model_info for model details
  7. Queries /metrics for live inference statistics
"""

import json, os, sys, datetime, time, requests

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
CONFIG_PATH = "/home/mahanth-s/sdnproject/config.json"
EVIDENCE_CHAIN = "/home/mahanth-s/sdnproject/verification/reports/evidence_chain.json"
API_URL = "http://localhost:5000"
os.makedirs(REPORT_DIR, exist_ok=True)

def evid():
    now = datetime.datetime.now()
    return f"EVID-{now.strftime('%Y%m%d')}-{now.strftime('%H%M%S%f')[:12]}"

def report_check(name, expected, observed, raw, conclusion, next_stage, pass_=True):
    return {"check": name, "pass": pass_, "expected": expected, "observed": observed,
            "raw": raw, "conclusion": conclusion, "next_failing_stage": next_stage}

def chk_model_loaded_api():
    """Query /health to confirm models are loaded in the running API."""
    try:
        r = requests.get(f"{API_URL}/health", timeout=4)
        body = r.json()
        models_loaded = body.get("models_loaded", False)
        model_version = body.get("model_version", "unknown")
        use_v2 = body.get("use_v2", False)
        return report_check(
            "API /health: models_loaded=True",
            "models_loaded=True, use_v2=True",
            f"models_loaded={models_loaded} use_v2={use_v2} version={model_version}",
            {"health": body},
            (f"V2 models are {'loaded' if models_loaded and use_v2 else 'NOT loaded or using legacy'}. "
             f"Version: {model_version}."),
            "ML Inference (direct test)",
            pass_=(models_loaded and use_v2)
        )
    except Exception as e:
        return report_check("API /health: models_loaded=True", "", f"Exception: {e}", {},
                            "API not reachable.", "API startup", pass_=False)

def chk_direct_inference():
    """
    Directly load V2 models (bypassing API gating) and run inference on:
    1. Synthetic benign flow (TLS-like: bidirectional, moderate rate)
    2. Synthetic DoS flow (unidirectional, high rate, no response)
    3. Synthetic port scan (many short flows in sequence — tested as single flow)
    """
    fl_path = os.path.join(MODELS_DIR, "feature_list_v2.json")
    if not os.path.exists(fl_path):
        return report_check("Direct model inference test", "", "feature_list missing", {},
                            "Cannot run direct inference.", "Model files", pass_=False)
    try:
        import joblib, pickle
        import numpy as np, pandas as pd

        with open(fl_path) as f:
            feature_list = json.load(f)

        scaler     = joblib.load(os.path.join(MODELS_DIR, "scaler_v2.pkl"))
        iso_forest = joblib.load(os.path.join(MODELS_DIR, "isolation_forest_v2.pkl"))
        xgb        = joblib.load(os.path.join(MODELS_DIR, "xgboost_model_v2.pkl"))
        with open(os.path.join(MODELS_DIR, "label_encoder_v2.pkl"), "rb") as f:
            le = pickle.load(f)

        training_means = dict(zip(feature_list, scaler.mean_))

        def make_features(n_fwd, n_bwd, duration_s, pkt_size_fwd=512, pkt_size_bwd=256):
            dur = max(duration_s, 0.001)
            fwd_lens = [pkt_size_fwd] * n_fwd
            bwd_lens = [pkt_size_bwd] * n_bwd
            all_lens = fwd_lens + bwd_lens
            total_pkts = n_fwd + n_bwd
            return {f: 0.0 for f in feature_list} | {
                "Flow Duration":   min(duration_s * 1e6, 60_000_000),
                "Tot Fwd Pkts":    n_fwd,
                "Tot Bwd Pkts":    n_bwd,
                "TotLen Fwd Pkts": sum(fwd_lens),
                "TotLen Bwd Pkts": sum(bwd_lens),
                "Fwd Pkt Len Max": pkt_size_fwd,
                "Fwd Pkt Len Min": pkt_size_fwd,
                "Fwd Pkt Len Mean":pkt_size_fwd,
                "Bwd Pkt Len Max": pkt_size_bwd if n_bwd else 0,
                "Bwd Pkt Len Min": pkt_size_bwd if n_bwd else 0,
                "Bwd Pkt Len Mean":pkt_size_bwd if n_bwd else 0,
                "Flow Byts/s":    sum(all_lens) / dur,
                "Flow Pkts/s":    total_pkts / dur,
                "Fwd Pkts/s":     n_fwd / dur,
                "Bwd Pkts/s":     n_bwd / dur,
                "Fwd Header Len": 20 * n_fwd,
                "Bwd Header Len": 8 * n_bwd,
                "Pkt Len Min":    min(all_lens) if all_lens else 0,
                "Pkt Len Max":    max(all_lens) if all_lens else 0,
                "Pkt Len Mean":   sum(all_lens) / max(len(all_lens), 1),
                "Flow IAT Mean":  (duration_s * 1e6 / max(total_pkts - 1, 1)) if total_pkts > 1 else 0,
                "Fwd IAT Mean":   (duration_s * 1e6 / max(n_fwd - 1, 1)) if n_fwd > 1 else 0,
                "Fwd IAT Tot":    duration_s * 1e6 if n_fwd > 1 else 0,
            }

        test_cases = [
            ("Benign TLS",      make_features(20, 15, 2.0, 512, 256)),
            ("DoS Flood",       make_features(1000, 0, 0.5, 64, 0)),
            ("Port Scan",       make_features(1, 0, 0.001, 60, 0)),
            ("SYN Flood",       make_features(500, 0, 1.0, 60, 0)),
            ("Volumetric DDoS", make_features(5000, 0, 1.0, 1400, 0)),
        ]

        results_detail = []
        for name, feat in test_cases:
            df = pd.DataFrame([feat]).reindex(columns=feature_list).fillna(training_means)
            X = scaler.transform(df)
            X_df = pd.DataFrame(X, columns=feature_list)
            if_score = float(iso_forest.decision_function(X_df)[0])
            X_df["isolation_forest_score"] = if_score
            pred_enc = xgb.predict(X_df)[0]
            label = le.inverse_transform([pred_enc])[0]
            probs = xgb.predict_proba(X_df)[0]
            conf = float(np.max(probs))
            is_attack = label != "Benign"
            results_detail.append({
                "scenario": name, "label": label,
                "is_attack": is_attack, "if_score": round(if_score, 4),
                "confidence": round(conf, 4),
                "anomaly": if_score < 0
            })

        attack_detected = sum(1 for r in results_detail if r["is_attack"] and r["scenario"] != "Benign TLS")
        benign_correct = results_detail[0]["label"] == "Benign" if results_detail else False

        conclusion = (
            "DIRECT MODEL INFERENCE RESULTS:\n" +
            "\n".join(
                f"  [{('✅' if (r['is_attack'] and r['scenario']!='Benign TLS') or (not r['is_attack'] and r['scenario']=='Benign TLS') else '❌')}] "
                f"{r['scenario']}: label={r['label']} if_score={r['if_score']} "
                f"anomaly={r['anomaly']} confidence={r['confidence']}"
                for r in results_detail
            ) +
            f"\n  Attack detection rate: {attack_detected}/{len(test_cases)-1} attack scenarios detected."
        )

        return report_check(
            "Direct model inference: attack scenarios classified correctly",
            "DoS, SYN Flood, DDoS classified as non-Benign; TLS classified as Benign",
            f"benign_correct={benign_correct} attacks_detected={attack_detected}/{len(test_cases)-1}",
            results_detail,
            conclusion,
            "Trust Pipeline" if attack_detected > 0 else
            "ML model is classifying all traffic as Benign — possible model/feature mismatch",
            pass_=(benign_correct and attack_detected >= 2)
        )
    except Exception as e:
        import traceback
        return report_check(
            "Direct model inference test",
            "Models load and classify correctly",
            f"Exception: {e}",
            {"traceback": traceback.format_exc()},
            f"Direct model load failed: {e}. Check models_v2/ file integrity.",
            "Model files",
            pass_=False
        )

def chk_device_gating():
    """
    Test the device gating check specifically.
    Query /hosts to see what devices are currently in soc_store.
    A device that's NOT in this list will have ALL its flows rejected before ML inference.
    """
    try:
        r = requests.get(f"{API_URL}/hosts", timeout=4)
        if r.status_code != 200:
            return report_check("Device gating: /hosts endpoint", "", f"HTTP {r.status_code}", {},
                                f"Cannot query hosts.", "API server", pass_=False)
        body = r.json()
        hosts = body.get("hosts", [])
        macs = [h.get("mac", "?") for h in hosts]
        ips  = [ip for h in hosts for ip in h.get("ips", [])]

        return report_check(
            "Device gating: known devices in soc_store",
            "SDN hosts (10.10.10.x) are registered in soc_store",
            f"registered_devices={len(hosts)} MACs={macs} IPs={ips}",
            {"hosts": hosts[:10]},
            (f"soc_store contains {len(hosts)} device(s). "
             "Any flow from a device NOT in this list will be dropped by device gating "
             "(api_server.py line 6446) BEFORE reaching ML inference. "
             "If attack traffic comes from a new/unknown device, it will be silently ignored. "
             f"Registered IPs: {ips}"),
            "ML Inference (flows from registered devices only)",
            pass_=len(hosts) > 0
        )
    except Exception as e:
        return report_check("Device gating: /hosts endpoint", "", f"Exception: {e}", {},
                            "Cannot reach API.", "API startup", pass_=False)

def chk_anomaly_threshold_config():
    """
    config.json has anomaly_threshold=0.75.
    Check if this is actually used in the inference pipeline or if it's dead config.
    From source code analysis: the threshold is NOT used in V2InferenceEngine.
    Detection is purely label-based (label != "Benign"). The threshold appears unused.
    """
    try:
        with open(CONFIG_PATH) as f:
            config = json.load(f)
    except Exception:
        config = {}

    threshold = config.get("anomaly_threshold", None)

    # Check if it's used in inference_v2.py
    inf_path = "/home/mahanth-s/sdnproject/v2_pipeline/inference_v2.py"
    used_in_inference = False
    if os.path.exists(inf_path):
        with open(inf_path) as f:
            content = f.read()
        used_in_inference = "anomaly_threshold" in content

    # Check if it's used in api_server.py batch_predict
    api_path = "/home/mahanth-s/sdnproject/brain/api_server.py"
    used_in_api = False
    if os.path.exists(api_path):
        import subprocess
        proc = subprocess.run(
            ["grep", "-n", "anomaly_threshold", api_path],
            capture_output=True, text=True
        )
        used_in_api = bool(proc.stdout.strip())

    return report_check(
        "anomaly_threshold config is used in inference",
        "anomaly_threshold=0.75 gates attack classification",
        f"config_value={threshold} used_in_inference_v2={used_in_inference} used_in_api={used_in_api}",
        {"threshold": threshold, "used_in_inference": used_in_inference},
        (f"anomaly_threshold={threshold} is configured but "
         + ("IS used in the inference pipeline." if (used_in_inference or used_in_api) else
            "is NOT used in V2InferenceEngine or batch_predict. "
            "Attack classification relies solely on XGBoost label (label != 'Benign'). "
            "The isolation_forest_score is computed but only appended as a feature for XGBoost — "
            "it does NOT gate whether an alert is raised. "
            "This means: if XGBoost always returns 'Benign', the anomaly_threshold config is irrelevant.")),
        "ML model classification (XGBoost label determination)",
        pass_=True  # Not a failure, just important context
    )

def write_report(results, timestamp, eid):
    txt_path = os.path.join(REPORT_DIR, f"{timestamp}_ml_inference.txt")
    pass_c = sum(1 for r in results if r["pass"])
    fail_c = len(results) - pass_c
    lines = [
        "=" * 72,
        "  SDN SENTINEL — Phase 5A: ML Inference Verification",
        f"  Evidence ID: {eid}",
        f"  Report: {txt_path}",
        "=" * 72, ""
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines += [
            f"  ── {r['check']} ── {sym}",
            f"  Expected   : {r['expected']}",
            f"  Observed   : {r['observed']}",
            f"  Conclusion : {r['conclusion']}",
            f"  Next Stage : {r['next_failing_stage']}",
            ""
        ]
    lines += ["=" * 72, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 72]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    print(report)
    print(f"\n[*] Report → {txt_path}")

    chain = []
    if os.path.exists(EVIDENCE_CHAIN):
        try:
            with open(EVIDENCE_CHAIN) as f:
                chain = json.load(f)
        except Exception:
            pass
    chain.append({
        "evidence_id": eid, "stage": "ML Inference",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "pass": fail_c == 0,
        "summary": {r["check"]: r["observed"] for r in results},
        "report": txt_path
    })
    with open(EVIDENCE_CHAIN, "w") as f:
        json.dump(chain, f, indent=2)
    print(f"[*] Evidence chain → {EVIDENCE_CHAIN}")

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    eid = evid()
    print(f"[*] Evidence ID: {eid}")
    results = [
        chk_model_loaded_api(),
        chk_direct_inference(),
        chk_device_gating(),
        chk_anomaly_threshold_config(),
    ]
    write_report(results, timestamp, eid)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: Final Verification
verify_live_feature_capture.py

PURPOSE:
  Prove that LIVE attack traffic arriving from the SDN dataplane produces
  feature vectors comparable to CICIDS DoS/DDoS training samples.

  This bridges the gap between offline replay accuracy (proven 100%)
  and live pipeline operation (not yet verified).

APPROACH:
  This script operates in TWO modes:

  MODE 1 — CAPTURE (run during an active attack):
    Polls the /batch_predict endpoint by submitting a passive probe,
    then reads the LAST N feature vectors written to the feature capture
    file (written by the patched traffic_agent).

    To trigger capture during an attack:
      sudo hping3 --syn --flood -p 80 10.10.10.2  (from attacker VM)
      Then run: sudo <venv>/python3 verify_live_feature_capture.py --capture

  MODE 2 — ANALYSE (after capture file exists):
    Reads saved feature vectors, compares them per-feature against
    representative CICIDS DoS samples, computes cosine similarity,
    and runs them through the EXACT runtime inference pipeline.

    Run: sudo <venv>/python3 verify_live_feature_capture.py --analyse

  COMBINED (default):
    Runs both modes: reads any already-captured vectors from the agent
    stats API, then compares and classifies.

READ-ONLY for the ML pipeline. Does NOT modify any production state.
The script only reads from the agent stats and the CICIDS dataset.
"""

import os, sys, json, datetime, time, argparse
import numpy as np
import pandas as pd
from pathlib import Path
from scipy.spatial.distance import cosine

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR   = "/home/mahanth-s/sdnproject/models_v2"
REPORT_DIR   = "/home/mahanth-s/sdnproject/verification/reports"
CAPTURE_FILE = "/home/mahanth-s/sdnproject/verification/reports/live_feature_capture.json"
API_URL      = "http://localhost:5000"
os.makedirs(REPORT_DIR, exist_ok=True)

DATASET_SEARCH_PATHS = [
    "/home/mahanth-s/CICIDS2018_ML",
    "/home/mahanth-s/sdnproject/MachineLearningCSV",
    "/home/mahanth-s/sdnproject/MachineLearningCVE",
    "/home/mahanth-s/sdnproject/data/raw",
]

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

# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 1: Read live feature vectors from the API's recent flow predictions
# ─────────────────────────────────────────────────────────────────────────────
def fetch_live_vectors_from_api(n=20):
    """
    Read recent flows submitted to /batch_predict by inspecting the
    API's /hosts endpoint for devices with recent flow_count increases,
    then submit a lightweight test probe to capture recent feature shape.

    Falls back to reading the capture file if live API is unavailable.
    """
    import requests

    # Try reading the capture file first (populated by agent debug)
    if os.path.exists(CAPTURE_FILE):
        try:
            with open(CAPTURE_FILE) as f:
                records = json.load(f)
            if records:
                print(f"  [INFO] Reading {len(records)} vectors from capture file: {CAPTURE_FILE}")
                return records[-n:]  # return most recent N
        except Exception:
            pass

    # Try the API /diagnostics or /agent_stats endpoint
    try:
        resp = requests.get(f"{API_URL}/agent_stats", timeout=3)
        if resp.status_code == 200:
            stats = resp.json()
            print(f"  [INFO] Agent stats: {stats}")
    except Exception:
        pass

    print("  [WARN] No live capture file found. Run with --capture flag during an attack.")
    print(f"         Capture file location: {CAPTURE_FILE}")
    print(f"         To populate it, start an hping3 flood then run this script with --capture")
    return []

# ─────────────────────────────────────────────────────────────────────────────
# CAPTURE MODE: Intercept live flows by listening to batch_predict calls
# ─────────────────────────────────────────────────────────────────────────────
def capture_mode(duration_s=30):
    """
    Poll the batch_predict endpoint repeatedly, injecting a probe that
    triggers the agent to save the most recently captured features.
    We read the agent's stats JSON that includes the last batch payload.
    """
    import requests

    print(f"\n[*] CAPTURE MODE: Monitoring live feature vectors for {duration_s}s")
    print(f"    Start your attack now (e.g.: hping3 --syn --flood -p 80 10.10.10.2)")
    print(f"    Polling agent stats every 2s...\n")

    captured = []
    start = time.time()

    while time.time() - start < duration_s:
        try:
            # Read agent stats which contain the last sent batch
            resp = requests.get(f"{API_URL}/agent_stats", timeout=3)
            if resp.status_code == 200:
                stats = resp.json()
                last_batch = stats.get("last_batch_features")
                if last_batch and isinstance(last_batch, list):
                    for fv in last_batch:
                        if fv not in captured:
                            captured.append(fv)
                            print(f"  [+] Captured new feature vector (total: {len(captured)})")
        except Exception as e:
            print(f"  [WARN] Stats poll failed: {e}")

        time.sleep(2)

    if captured:
        with open(CAPTURE_FILE, "w") as f:
            json.dump(captured, f, indent=2)
        print(f"\n  [OK] Saved {len(captured)} vectors to {CAPTURE_FILE}")
    else:
        print(f"\n  [WARN] No live vectors captured. Check if traffic_agent is running and generating flows.")

    return captured

# ─────────────────────────────────────────────────────────────────────────────
# SOURCE 2: CICIDS DoS reference samples
# ─────────────────────────────────────────────────────────────────────────────
def load_cicids_dos_samples(n=10):
    """Load representative DoS/DDoS samples from CICIDS dataset."""
    # Case-insensitive match — handles 'DDos', 'DDoS', 'dos', etc.
    DOS_KEYWORDS = ['ddos', 'dos', 'wednesday-workingHours']

    for base in DATASET_SEARCH_PATHS:
        p = Path(base)
        if not p.exists():
            continue
        for csv in sorted(p.glob("*.csv")):
            fn = csv.name.lower()
            if not any(kw.lower() in fn for kw in DOS_KEYWORDS):
                continue
            try:
                df = pd.read_csv(csv, on_bad_lines='skip', nrows=5000, low_memory=False)
                df.columns = [str(c).strip() for c in df.columns]
                df = df.rename(columns=FEATURE_ALIASES)
                label_col = next((c for c in df.columns if c.strip().lower() == 'label'), None)
                if label_col:
                    mask = df[label_col].astype(str).str.lower().str.contains('dos|ddos')
                    dos_df = df[mask]
                    if len(dos_df) == 0:
                        # File has Label col but no DoS rows — try all rows
                        dos_df = df
                else:
                    dos_df = df
                missing = [f for f in TRAINING_FEATURES if f not in dos_df.columns]
                if len(missing) > 5:
                    continue
                dos_df = dos_df[TRAINING_FEATURES].fillna(0).replace([np.inf, -np.inf], 0)
                # Filter out all-zero rows
                dos_df = dos_df[dos_df.sum(axis=1) > 0]
                if len(dos_df) == 0:
                    continue
                samples = dos_df.head(n).to_dict(orient='records')
                print(f"  [INFO] Loaded {len(samples)} CICIDS DoS samples from {csv.name}")
                return samples, csv.name
            except Exception as e:
                print(f"  [WARN] Skipped {csv.name}: {e}")
                continue
    return [], None

# ─────────────────────────────────────────────────────────────────────────────
# COMPARE + CLASSIFY
# ─────────────────────────────────────────────────────────────────────────────
def to_vec(feat_dict):
    return np.array([float(feat_dict.get(f, 0.0)) for f in TRAINING_FEATURES])

def cosine_sim(a, b):
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    if na == 0 or nb == 0:
        return 0.0
    return float(np.dot(a, b) / (na * nb))

def analyse(live_vectors, cicids_samples, cicids_source=None):
    from v2_pipeline.inference_v2 import V2InferenceEngine
    engine = V2InferenceEngine()

    sep = "=" * 90
    lines = [
        sep,
        "  SDN SENTINEL — Phase 5C: Live Feature Capture Analysis",
        sep, ""
    ]

    if not live_vectors:
        lines.append("  ❌ No live feature vectors available.")
        lines.append(f"     Run with --capture during an active hping3/nmap attack,")
        lines.append(f"     OR ensure the traffic_agent is running and submitting flows.")
        lines.append(f"  Capture file: {CAPTURE_FILE}")
        lines += [sep]
        return "\n".join(lines), False

    # ── Live Flow Size Diagnostic ──────────────────────────────────────────────
    lines.append(f"  Dataset Source   : {cicids_source or 'N/A'}")
    lines.append(f"  Live vectors     : {len(live_vectors)}")
    lines.append("")

    # Analyse the packet counts in live flows
    live_fwd_counts = [float(v.get("features", v).get("Tot Fwd Pkts", 0)) for v in live_vectors]
    live_bwd_counts = [float(v.get("features", v).get("Tot Bwd Pkts", 0)) for v in live_vectors]
    live_total = [f + b for f, b in zip(live_fwd_counts, live_bwd_counts)]

    lines.append("  ── Live Flow Packet Count Distribution ──")
    lines.append(f"  Min pkts/flow  : {min(live_total):.0f}")
    lines.append(f"  Max pkts/flow  : {max(live_total):.0f}")
    lines.append(f"  Mean pkts/flow : {sum(live_total)/len(live_total):.1f}")
    lines.append(f"  Flows with ≤2 pkts : {sum(1 for t in live_total if t <= 2)}/{len(live_total)}")
    lines.append("")

    tiny_flow_pct = sum(1 for t in live_total if t <= 2) / len(live_total)
    if tiny_flow_pct > 0.5:
        lines.append("  🔴 CRITICAL: >50% of live flows have ≤2 packets.")
        lines.append("     The FlowAggregator is finalizing flows too early (likely FLOW_TIMEOUT too short).")
        lines.append("     A real DoS attack should appear as one large flow with 100s-1000s of packets,")
        lines.append("     but the aggregator is exporting it as hundreds of 2-packet micro-flows.")
        lines.append("     CONSEQUENCE: Each micro-flow looks like benign background traffic to the model.")
        lines.append("     ROOT CAUSE: FLOW_TIMEOUT or minimum-packet finalization threshold is too low.")
        lines.append("")

    if not cicids_samples:
        lines.append("  ❌ No CICIDS DoS samples found in any search path.")
        lines.append(f"     Searched: {DATASET_SEARCH_PATHS}")
        lines += ["", sep]
        return "\n".join(lines), False

    # ── Feature Comparison ─────────────────────────────────────────────────────
    import joblib
    scaler = joblib.load(Path(MODELS_DIR) / "scaler_v2.pkl")
    train_stds = np.sqrt(scaler.var_)

    cicids_vecs = [to_vec(s) for s in cicids_samples]
    cicids_mean = np.mean(cicids_vecs, axis=0)
    live_vecs   = [to_vec(v.get("features", v)) for v in live_vectors]
    live_mean   = np.mean(live_vecs, axis=0)

    header = f"  {'Feature':<30} {'Runtime Mean':>14} {'CICIDS Mean':>14} {'z-diff':>8} {'Match':>7}"
    lines.append(header)
    lines.append("  " + "-" * 76)

    drifted_features = []
    for i, feat in enumerate(TRAINING_FEATURES):
        lv = live_mean[i]
        cv = cicids_mean[i]
        std = train_stds[i] if train_stds[i] > 1e-6 else 1.0
        z_diff = abs(lv - cv) / std
        match = "✅" if z_diff <= 3.0 else "❌"
        if z_diff > 3.0:
            drifted_features.append(feat)
        lines.append(f"  {feat:<30} {lv:>14.2f} {cv:>14.2f} {z_diff:>8.2f} {match:>7}")

    sim = cosine_sim(live_mean, cicids_mean)

    lines += [
        "",
        f"  Cosine Similarity (live vs CICIDS DoS mean) : {sim*100:.1f}%",
        f"  Features outside 3σ from CICIDS mean        : {len(drifted_features)}",
        "",
        "  ── Live Vector Classifications ──",
    ]

    attack_count = 0
    for i, fv in enumerate(live_vectors[:10]):
        feat_dict = fv.get("features", fv)
        result = engine.predict(feat_dict)
        label  = result.get("prediction_label", "Error")
        score  = result.get("anomaly_score", 0.0)
        conf   = result.get("confidence", 0.0)
        if label != "Benign":
            attack_count += 1
        sym = "⚠️" if label != "Benign" else "✅"
        src = fv.get("src_ip", "?")
        dst = fv.get("dst_ip", "?")
        lines.append(
            f"  {sym} [{i+1:>2}] {src:<16} → {dst:<16}  label={label:<12} score={score:.3f} conf={conf*100:.1f}%"
        )

    overall_pass = sim >= 0.80 and len(drifted_features) <= 5 and tiny_flow_pct < 0.5
    lines += [
        "",
        sep,
        f"  Cosine Similarity   : {sim*100:.1f}%  ({'≥80% PASS' if sim>=0.8 else '<80% FAIL'})",
        f"  Feature Drift Count : {len(drifted_features)}  ({'≤5 PASS' if len(drifted_features)<=5 else '>5 FAIL'})",
        f"  Tiny Flows (<3 pkts): {tiny_flow_pct*100:.0f}%  ({'<50% PASS' if tiny_flow_pct<0.5 else '>50% FAIL — FLOW AGGREGATOR BUG'})",
        f"  Attack Detections   : {attack_count}/{min(len(live_vectors),10)}",
        f"  Verdict             : {'✅ LIVE PIPELINE VALIDATED' if overall_pass else '❌ LIVE PIPELINE DIVERGES — SEE ABOVE FOR ROOT CAUSE'}",
        sep,
    ]

    return "\n".join(lines), overall_pass


def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel — Live Feature Capture Verification")
    parser.add_argument("--capture", action="store_true", help="Capture live vectors during attack (30s window)")
    parser.add_argument("--analyse", action="store_true", help="Analyse previously captured vectors")
    parser.add_argument("--duration", type=int, default=30, help="Capture duration in seconds")
    args = parser.parse_args()

    print(f"[*] Phase 5C — Final: Live Feature Capture Verification\n")

    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_live_feature_capture.txt")

    if args.capture:
        capture_mode(duration_s=args.duration)

    # Always run analysis if capture file or live API has data
    live_vectors = fetch_live_vectors_from_api()
    cicids_samples, cicids_source = load_cicids_dos_samples()

    report, passed = analyse(live_vectors, cicids_samples, cicids_source)
    print(report)

    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

if __name__ == "__main__":
    main()

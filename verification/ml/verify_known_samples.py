#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: ML Validation Step 4
verify_known_samples.py

Read-only. Replays ground-truth samples from CICIDS datasets through
the EXACT runtime inference pipeline. Reports per-class accuracy.
"""

import os, sys, json, datetime, pickle, random
import numpy as np
import pandas as pd
import joblib
from pathlib import Path

sys.path.insert(0, "/home/mahanth-s/sdnproject")

MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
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

SAMPLES_PER_CLASS = 50

def normalize_label(label_str):
    l = label_str.strip().lower()
    if l == 'benign': return 'Benign'
    if 'ddos' in l or 'dos' in l: return 'DoS/DDoS'
    if 'portscan' in l or 'probe' in l: return 'Probe'
    if 'infiltration' in l: return 'Infiltration'
    if 'web' in l: return 'Web Attack'
    if 'bot' in l: return 'Bot'
    if 'brute' in l: return 'Web Attack'
    return 'Other'

def discover_and_load_samples():
    """Load samples from the first viable 40-feature dataset source."""
    for base in DATASET_SEARCH_PATHS:
        p = Path(base)
        if not p.exists():
            continue
        csvs = list(p.glob("*.csv"))
        if not csvs:
            continue
        frames = []
        for csv in csvs[:10]:  # cap at 10 files
            try:
                df = pd.read_csv(csv, on_bad_lines='skip', nrows=10000)
                df.columns = [str(c).strip() for c in df.columns]
                df = df.rename(columns=FEATURE_ALIASES)
                missing = [f for f in TRAINING_FEATURES if f not in df.columns]
                if len(missing) > 5:
                    continue
                # Extract label
                label_col = next((c for c in df.columns if c.strip().lower() == 'label'), None)
                if label_col is None:
                    fn = csv.name.lower()
                    if 'ddos' in fn or 'dos' in fn: label_val = 'DoS/DDoS'
                    elif 'portscan' in fn: label_val = 'Probe'
                    elif 'benign' in fn or 'monday' in fn or 'wednesday' in fn: label_val = 'Benign'
                    elif 'bot' in fn: label_val = 'Bot'
                    else: label_val = 'Other'
                    df['_label'] = label_val
                else:
                    df['_label'] = df[label_col].astype(str).apply(normalize_label)
                frames.append(df)
            except Exception as e:
                print(f"  [WARN] Skipped {csv.name}: {e}")
        if frames:
            combined = pd.concat(frames, ignore_index=True)
            return str(base), combined
    return None, None

def run_inference_exact_pipeline(features_dict):
    """Run through the EXACT runtime inference_v2.py pipeline."""
    from v2_pipeline.inference_v2 import V2InferenceEngine
    engine = V2InferenceEngine()
    return engine.predict(features_dict)

def main():
    print("[*] Phase 5C — Step 4: Known Sample Replay\n")
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_path = os.path.join(REPORT_DIR, f"{ts}_known_samples.txt")

    dataset_source, df = discover_and_load_samples()
    if df is None:
        print("❌ No 40-feature CICIDS dataset found. Cannot run known sample replay.")
        print(f"   Searched: {DATASET_SEARCH_PATHS}")
        return

    print(f"  Dataset Source: {dataset_source}")
    print(f"  Total rows loaded: {len(df)}")

    # Get unique classes
    classes = df['_label'].unique().tolist()
    print(f"  Classes found: {classes}\n")

    class_results = {}
    for cls in classes:
        cls_df = df[df['_label'] == cls].head(SAMPLES_PER_CLASS)
        correct = 0
        total = len(cls_df)
        if total == 0:
            continue

        for _, row in cls_df.iterrows():
            features = {}
            for feat in TRAINING_FEATURES:
                val = row.get(feat, 0.0)
                try:
                    val = float(val)
                    if np.isnan(val) or np.isinf(val):
                        val = 0.0
                except:
                    val = 0.0
                features[feat] = val

            result = run_inference_exact_pipeline(features)
            predicted = result.get("prediction_label", "Error")
            # Expected: Benign→Benign, DoS/DDoS→not Benign
            if cls == 'Benign':
                if predicted == 'Benign':
                    correct += 1
            else:
                if predicted != 'Benign':
                    correct += 1

        accuracy = correct / total if total > 0 else 0
        class_results[cls] = {
            "samples": total,
            "correct": correct,
            "accuracy": f"{accuracy * 100:.1f}%",
            "pass": accuracy >= 0.5
        }

    sep = "=" * 72
    lines = [sep, "  SDN SENTINEL — Phase 5C: Known Sample Replay", sep, "",
             f"  Dataset Source : {dataset_source}", ""]

    confusion = []
    for cls, res in class_results.items():
        sym = "✅" if res["pass"] else "❌"
        lines.append(f"  {sym} {cls:20s}: {res['accuracy']:>6s} accuracy  ({res['correct']}/{res['samples']} correct)")
        confusion.append({"class": cls, **res})

    lines += ["", sep]
    report = "\n".join(lines)
    print(report)
    with open(report_path, "w") as f:
        f.write(report)
    print(f"\n[*] Report → {report_path}")

if __name__ == "__main__":
    main()

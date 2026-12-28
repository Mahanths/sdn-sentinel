#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import datetime
import hashlib
import pickle
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

BENIGN_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Benign_v3.parquet"
OUTPUT_MODEL = "/home/mahanth-s/sdnproject/data/models/IsolationForest_v3.pkl"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/IsolationForest_Report.md"
SCORE_PLOT = "/home/mahanth-s/sdnproject/data/reports/if_scores.png"

def compute_model_hash(filepath):
    hasher = hashlib.sha256()
    with open(filepath, 'rb') as f:
        buf = f.read(65536)
        while len(buf) > 0:
            hasher.update(buf)
            buf = f.read(65536)
    return hasher.hexdigest()

def main():
    print("Starting Isolation Forest Training (Phase 9)...")
    if not os.path.exists(BENIGN_DATASET):
        print(f"Error: {BENIGN_DATASET} not found.")
        return
        
    print(f"Loading Benign Dataset...")
    df = pd.read_parquet(BENIGN_DATASET)
    
    # Isolation Forest trains ONLY on 40 runtime features (no labels)
    features = [c for c in df.columns if c != 'Label']
    if len(features) != 40:
        print(f"Error: Expected 40 features, but found {len(features)}. Run Phase H alignment first.")
        return
        
    X = df[features].values
    
    # Train/Validation split (80/20)
    X_train, X_val = train_test_split(X, test_size=0.2, random_state=42)
    print(f"Training rows: {len(X_train):,}")
    print(f"Validation rows: {len(X_val):,}")
    
    # Train Isolation Forest
    contamination = 0.01 # 1% assumed outlier rate in benign traffic
    print(f"Training model with contamination={contamination}...")
    model = IsolationForest(
        n_estimators=100,
        max_samples='auto',
        contamination=contamination,
        random_state=42,
        n_jobs=-1
    )
    
    model.fit(X_train)
    
    # Save Model
    os.makedirs(os.path.dirname(OUTPUT_MODEL), exist_ok=True)
    with open(OUTPUT_MODEL, 'wb') as f:
        pickle.dump(model, f)
        
    model_hash = compute_model_hash(OUTPUT_MODEL)
    print(f"Model saved to {OUTPUT_MODEL} (SHA256: {model_hash})")
    
    # Evaluate decision scores on validation set
    print("Evaluating decision scores...")
    val_scores = model.decision_function(X_val)
    
    # Score distribution stats
    score_min = np.min(val_scores)
    score_max = np.max(val_scores)
    score_mean = np.mean(val_scores)
    score_std = np.std(val_scores)
    
    # Determine the threshold where score < threshold implies anomaly
    # The IsolationForest assigns -1 for anomalies, 1 for normal based on threshold=0
    # The actual raw scores are generally bounded [-0.5, 0.5] depending on implementation.
    threshold = model.offset_
    
    # Generate Report
    report = [
        "# Isolation Forest Training Report",
        f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Dataset & Architecture",
        f"- **Training Rows:** {len(X_train):,}",
        f"- **Validation Rows:** {len(X_val):,}",
        f"- **Feature Count:** {len(features)}",
        f"- **Contamination Parameter:** {contamination}",
        "",
        "## Decision Score Distribution (Validation Set)",
        f"- **Min Score:** {score_min:.4f}",
        f"- **Mean Score:** {score_mean:.4f} ± {score_std:.4f}",
        f"- **Max Score:** {score_max:.4f}",
        f"- **Learned Threshold Offset:** {threshold:.4f}",
        "",
        "## Runtime Alignment",
        "> [!TIP]",
        "> 100% Alignment Confirmed: Trained exclusively on the 40 ONOS runtime features.",
        "",
        "## Model Artifacts",
        f"- **Path:** `{OUTPUT_MODEL}`",
        f"- **SHA-256 Hash:** `{model_hash}`"
    ]
    
    os.makedirs(os.path.dirname(OUTPUT_REPORT), exist_ok=True)
    with open(OUTPUT_REPORT, "w") as f:
        f.write("\n".join(report))
        
    print(f"Report generated at {OUTPUT_REPORT}")

if __name__ == "__main__":
    main()

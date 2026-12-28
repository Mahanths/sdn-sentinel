#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import datetime
import hashlib
import pickle
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, accuracy_score, precision_score, recall_score, f1_score

DATASET_PATH = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Combined_Scored_v3.parquet"
OUTPUT_MODEL = "/home/mahanth-s/sdnproject/data/models/XGBoost_v3.pkl"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/XGBoost_Report.md"

def compute_model_hash(filepath):
    hasher = hashlib.sha256()
    with open(filepath, 'rb') as f:
        buf = f.read(65536)
        while len(buf) > 0:
            hasher.update(buf)
            buf = f.read(65536)
    return hasher.hexdigest()

def main():
    print("Starting XGBoost Training (Phase 9)...")
    if not os.path.exists(DATASET_PATH):
        print(f"Error: Dataset not found at {DATASET_PATH}")
        return
        
    print(f"Loading Scored Dataset...")
    df = pd.read_parquet(DATASET_PATH)
    
    # Check for 41 features + 1 Label
    if len(df.columns) != 42:
        print(f"Error: Expected 42 columns, got {len(df.columns)}")
        return
        
    print("Preparing data...")
    # Label Encoding (0: BENIGN, 1: ATTACK)
    df['Binary_Label'] = df['Label'].apply(lambda x: 0 if x == 'BENIGN' else 1)
    
    y = df['Binary_Label'].values
    X = df.drop(columns=['Label', 'Binary_Label']).values
    feature_names = df.drop(columns=['Label', 'Binary_Label']).columns.tolist()
    
    # Train/Validation split (80/20)
    X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Class Balance
    train_balance = pd.Series(y_train).value_counts().to_dict()
    val_balance = pd.Series(y_val).value_counts().to_dict()
    
    print(f"Training rows: {len(X_train):,} | Benign: {train_balance.get(0, 0):,}, Attack: {train_balance.get(1, 0):,}")
    
    print("Training XGBoost Classifier...")
    model = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        random_state=42,
        n_jobs=-1,
        use_label_encoder=False,
        eval_metric='logloss'
    )
    
    model.fit(X_train, y_train)
    
    # Evaluation
    print("Evaluating Model...")
    y_pred = model.predict(X_val)
    y_prob = model.predict_proba(X_val)[:, 1]
    
    cm = confusion_matrix(y_val, y_pred)
    acc = accuracy_score(y_val, y_pred)
    prec = precision_score(y_val, y_pred)
    rec = recall_score(y_val, y_pred)
    f1 = f1_score(y_val, y_pred)
    roc_auc = roc_auc_score(y_val, y_prob)
    
    # Feature Importance
    importance_dict = dict(zip(feature_names, model.feature_importances_))
    sorted_importance = sorted(importance_dict.items(), key=lambda x: x[1], reverse=True)
    
    # Save Model
    os.makedirs(os.path.dirname(OUTPUT_MODEL), exist_ok=True)
    with open(OUTPUT_MODEL, 'wb') as f:
        pickle.dump(model, f)
        
    model_hash = compute_model_hash(OUTPUT_MODEL)
    print(f"Model saved to {OUTPUT_MODEL} (SHA256: {model_hash})")
    
    # Generate Report
    report = [
        "# XGBoost Training Report",
        f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Dataset & Architecture",
        f"- **Training Rows:** {len(X_train):,}",
        f"- **Validation Rows:** {len(X_val):,}",
        f"- **Input Features:** {len(feature_names)} (40 Network + 1 IF Anomaly Score)",
        "",
        "## Class Balance (Training Set)",
        f"- **BENIGN (0):** {train_balance.get(0, 0):,}",
        f"- **ATTACK (1):** {train_balance.get(1, 0):,}",
        "",
        "## Validation Metrics",
        f"- **Accuracy:** {acc:.4f}",
        f"- **Precision:** {prec:.4f}",
        f"- **Recall:** {rec:.4f}",
        f"- **F1-Score:** {f1:.4f}",
        f"- **ROC-AUC:** {roc_auc:.4f}",
        "",
        "## Confusion Matrix",
        "```text",
        f"TN: {cm[0][0]:,} | FP: {cm[0][1]:,}",
        f"FN: {cm[1][0]:,} | TP: {cm[1][1]:,}",
        "```",
        "",
        "## Top 10 Feature Importances",
    ]
    for feat, imp in sorted_importance[:10]:
        report.append(f"- `{feat}`: {imp:.4f}")
        
    report.extend([
        "",
        "## Model Artifacts",
        f"- **Path:** `{OUTPUT_MODEL}`",
        f"- **SHA-256 Hash:** `{model_hash}`"
    ])
    
    os.makedirs(os.path.dirname(OUTPUT_REPORT), exist_ok=True)
    with open(OUTPUT_REPORT, "w") as f:
        f.write("\n".join(report))
        
    print(f"Report generated at {OUTPUT_REPORT}")

if __name__ == "__main__":
    main()

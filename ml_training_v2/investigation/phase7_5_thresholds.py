import sys
import os
import json
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.metrics import roc_auc_score, f1_score, precision_score, recall_score, confusion_matrix
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier
import logging

logging.basicConfig(level=logging.INFO)
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from train_v2_adapted import CICIDSDataLoader

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
output_dir = os.path.join(base_dir, "investigation", "phase7")
os.makedirs(output_dir, exist_ok=True)

print("Loading data for Phase 7.5 (Threshold Optimization)...")
loader = CICIDSDataLoader(
    benign_dir='/home/mahanth-s/CICIDS2018_ML',
    attack_dir='/home/mahanth-s/sdnproject_backup_2026-04-23_COMPLETE (4)/sdnproject/zerotrust_framework/MachineLearningCVE',
    dataset_2017_dir='/home/mahanth-s/sdnproject/MachineLearningCSV/MachineLearningCVE'
)
X_raw, y_raw = loader.load_data(sample_size=30000)
X_raw = X_raw.replace([np.inf, -np.inf], np.nan).fillna(0)

# Load existing scaler and IF
iso_forest = joblib.load(os.path.join(base_dir, "models_v2", "isolation_forest_v2.pkl"))
with open(os.path.join(base_dir, "preprocessor", "java_preprocessor_config.json"), 'r') as f:
    scaler_info = json.load(f)
with open(os.path.join(base_dir, "models_v2", "model_metadata.json"), 'r') as f:
    metadata = json.load(f)

# Scaling
scaling_map, robust, standard = scaler_info["scaling_map"], scaler_info["robust_scaler"], scaler_info["standard_scaler"]
X_scaled = X_raw.copy()
for col in X_scaled.columns:
    if col in scaling_map:
        methods = scaling_map[col]
        if "log1p" in methods:
            X_scaled.loc[X_scaled[col] < 0, col] = 0.0
            X_scaled[col] = np.log1p(X_scaled[col])
        if "RobustScaler" in methods and col in robust:
            c, s = robust[col]["center"], robust[col]["scale"]
            if s != 0: X_scaled[col] = (X_scaled[col] - c) / s
        if "StandardScaler" in methods and col in standard:
            m, s = standard[col]["mean"], standard[col]["scale"]
            if s != 0: X_scaled[col] = (X_scaled[col] - m) / s

raw_scores = iso_forest.score_samples(X_scaled.values)
if_min, if_max = metadata["if_min"], metadata["if_max"]
scale_factor = 1.0 / (if_max - if_min) if (if_max - if_min) != 0 else 1.0
anomaly_scores = (-raw_scores - if_min) * scale_factor

df = X_scaled.copy()
df['Anomaly_Score'] = anomaly_scores
df['Is_Attack'] = [0 if l == 'Benign' else 1 for l in y_raw]

X_train, X_test, y_train, y_test = train_test_split(df.drop(['Is_Attack'], axis=1), df['Is_Attack'], test_size=0.3, random_state=42)

print("Training Baseline (40 features + Anomaly) for comparison...")
xgb_base = XGBClassifier(n_estimators=100, max_depth=6, random_state=42, n_jobs=-1, eval_metric='logloss')
xgb_base.fit(X_train, y_train)
base_probs = xgb_base.predict_proba(X_test)[:, 1]

print("Training XGBoost (40 features only) for Late Fusion...")
xgb_40 = XGBClassifier(n_estimators=100, max_depth=6, random_state=42, n_jobs=-1, eval_metric='logloss')
xgb_40.fit(X_train.drop('Anomaly_Score', axis=1), y_train)
late_fusion_xgb_probs = xgb_40.predict_proba(X_test.drop('Anomaly_Score', axis=1))[:, 1]
late_fusion_if_scores = X_test['Anomaly_Score'].values

results = []

def eval_metrics(preds, y_true):
    tn, fp, fn, tp = confusion_matrix(y_true, preds).ravel()
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    return prec, rec, f1, fpr

# 1. Sweep Baseline
print("Sweeping Baseline Early Fusion thresholds...")
for tb in np.linspace(0.1, 0.9, 9):
    preds = (base_probs > tb).astype(int)
    prec, rec, f1, fpr = eval_metrics(preds, y_test)
    results.append({
        'Model': 'Early Fusion (Baseline)',
        'XGB_Threshold': tb,
        'IF_Threshold': 'N/A',
        'Precision': prec,
        'Recall': rec,
        'F1': f1,
        'FPR': fpr
    })

# 2. Sweep Late Fusion
print("Sweeping Late Fusion thresholds...")
tx_range = np.linspace(0.3, 0.7, 5)
ti_range = np.linspace(0.7, 0.99, 10)

for tx in tx_range:
    for ti in ti_range:
        preds = ((late_fusion_xgb_probs > tx) | (late_fusion_if_scores > ti)).astype(int)
        prec, rec, f1, fpr = eval_metrics(preds, y_test)
        results.append({
            'Model': 'Late Fusion',
            'XGB_Threshold': tx,
            'IF_Threshold': ti,
            'Precision': prec,
            'Recall': rec,
            'F1': f1,
            'FPR': fpr
        })

res_df = pd.DataFrame(results)
res_df.to_csv(os.path.join(output_dir, "phase7_5_results.csv"), index=False)

# Get best configurations
best_early = res_df[res_df['Model'] == 'Early Fusion (Baseline)'].sort_values('F1', ascending=False).iloc[0]
best_late = res_df[res_df['Model'] == 'Late Fusion'].sort_values('F1', ascending=False).iloc[0]

with open(os.path.join(output_dir, "phase7_5_summary.md"), "w") as f:
    f.write("# Phase 7.5: Threshold Optimization\n\n")
    f.write("## Best Early Fusion (Current Architecture)\n")
    f.write(f"- Threshold: {best_early['XGB_Threshold']:.2f}\n")
    f.write(f"- Precision: {best_early['Precision']:.4f}\n")
    f.write(f"- Recall: {best_early['Recall']:.4f}\n")
    f.write(f"- F1-Score: {best_early['F1']:.4f}\n")
    f.write(f"- False Positive Rate: {best_early['FPR']:.4f}\n\n")

    f.write("## Best Late Fusion (Proposed Architecture)\n")
    f.write(f"- XGBoost Threshold (Tx): {best_late['XGB_Threshold']:.2f}\n")
    f.write(f"- IF Threshold (Ti): {best_late['IF_Threshold']:.2f}\n")
    f.write(f"- Precision: {best_late['Precision']:.4f}\n")
    f.write(f"- Recall: {best_late['Recall']:.4f}\n")
    f.write(f"- F1-Score: {best_late['F1']:.4f}\n")
    f.write(f"- False Positive Rate: {best_late['FPR']:.4f}\n\n")

print("Phase 7.5 Complete. Results saved.")

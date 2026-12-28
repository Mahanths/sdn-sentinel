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

print("Loading data for Phase 7.2 (Alternative Training Strategies)...")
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

results = {}
def evaluate_model(name, model, X_tr, X_te):
    model.fit(X_tr, y_train)
    preds_proba = model.predict_proba(X_te)[:, 1]
    preds = (preds_proba > 0.5).astype(int)
    results[name] = {
        'Precision': precision_score(y_test, preds),
        'Recall': recall_score(y_test, preds),
        'F1': f1_score(y_test, preds),
        'ROC-AUC': roc_auc_score(y_test, preds_proba)
    }
    print(f"[{name}] AUC: {results[name]['ROC-AUC']:.4f}, F1: {results[name]['F1']:.4f}")

# 1. Baseline
print("Training Variant 1: Baseline (40 + Anomaly)")
xgb_base = XGBClassifier(n_estimators=100, max_depth=6, random_state=42, n_jobs=-1, eval_metric='logloss')
evaluate_model("Baseline", xgb_base, X_train, X_test)

# 2. 40 Features Only
print("Training Variant 2: 40 Features Only")
xgb_40 = XGBClassifier(n_estimators=100, max_depth=6, random_state=42, n_jobs=-1, eval_metric='logloss')
evaluate_model("40_Features_Only", xgb_40, X_train.drop('Anomaly_Score', axis=1), X_test.drop('Anomaly_Score', axis=1))

# 3. Anomaly Score Only
print("Training Variant 3: Anomaly Score Only")
xgb_anomaly = XGBClassifier(n_estimators=100, max_depth=6, random_state=42, n_jobs=-1, eval_metric='logloss')
evaluate_model("Anomaly_Score_Only", xgb_anomaly, X_train[['Anomaly_Score']], X_test[['Anomaly_Score']])

# 4. Reduced Feature Set + Anomaly
print("Training Variant 4: Reduced Feature Set + Anomaly")
# Pick top 5 most important features from a quick RF, drop them to force reliance on Anomaly_Score
from sklearn.ensemble import RandomForestClassifier
rf = RandomForestClassifier(n_estimators=20, random_state=42).fit(X_train.drop('Anomaly_Score', axis=1), y_train)
top_features = X_train.drop('Anomaly_Score', axis=1).columns[np.argsort(rf.feature_importances_)[-10:]].tolist()
print(f"Dropping top 10 features: {top_features}")
evaluate_model("Reduced_Features_Anomaly", xgb_base, X_train.drop(top_features, axis=1), X_test.drop(top_features, axis=1))

# 5. Regularized XGBoost
print("Training Variant 5: Regularized XGBoost")
xgb_reg = XGBClassifier(n_estimators=100, max_depth=4, reg_alpha=10, reg_lambda=10, random_state=42, n_jobs=-1, eval_metric='logloss')
evaluate_model("Regularized_Baseline", xgb_reg, X_train, X_test)

with open(os.path.join(output_dir, "phase7_2_results.json"), "w") as f:
    json.dump(results, f, indent=2)

# Save markdown table
with open(os.path.join(output_dir, "phase7_2_results.md"), "w") as f:
    f.write("| Variant | ROC-AUC | F1-Score | Precision | Recall |\n")
    f.write("|---------|---------|----------|-----------|--------|\n")
    for name, metrics in results.items():
        f.write(f"| {name} | {metrics['ROC-AUC']:.4f} | {metrics['F1']:.4f} | {metrics['Precision']:.4f} | {metrics['Recall']:.4f} |\n")
print("Phase 7.2 Complete.")

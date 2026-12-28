import sys
import os
import json
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.metrics import mutual_info_score
from sklearn.feature_selection import mutual_info_classif
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import roc_auc_score, f1_score
import logging

logging.basicConfig(level=logging.INFO)

# Add parent to path for CICIDSDataLoader
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from train_v2_adapted import CICIDSDataLoader

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
output_dir = os.path.join(base_dir, "investigation", "phase7")
os.makedirs(output_dir, exist_ok=True)

print("Loading subset of data for Phase 7.1 analysis...")
loader = CICIDSDataLoader(
    benign_dir='/home/mahanth-s/CICIDS2018_ML',
    attack_dir='/home/mahanth-s/sdnproject_backup_2026-04-23_COMPLETE (4)/sdnproject/zerotrust_framework/MachineLearningCVE',
    dataset_2017_dir='/home/mahanth-s/sdnproject/MachineLearningCSV/MachineLearningCVE'
)
# Load 50k from each file to keep memory manageable for analysis
X_raw, y_raw = loader.load_data(sample_size=50000)
X_raw = X_raw.replace([np.inf, -np.inf], np.nan).fillna(0)

# Load existing scaler and Isolation Forest
print("Loading v2 models...")
iso_forest = joblib.load(os.path.join(base_dir, "models_v2", "isolation_forest_v2.pkl"))
with open(os.path.join(base_dir, "preprocessor", "java_preprocessor_config.json"), 'r') as f:
    scaler_info = json.load(f)

with open(os.path.join(base_dir, "models_v2", "model_metadata.json"), 'r') as f:
    metadata = json.load(f)

# Manually scale
print("Applying scaling...")
scaling_map = scaler_info["scaling_map"]
robust = scaler_info["robust_scaler"]
standard = scaler_info["standard_scaler"]

X_scaled = X_raw.copy()
for col in X_scaled.columns:
    if col in scaling_map:
        methods = scaling_map[col]
        if "log1p" in methods:
            X_scaled.loc[X_scaled[col] < 0, col] = 0.0
            X_scaled[col] = np.log1p(X_scaled[col])
        if "RobustScaler" in methods and col in robust:
            c = robust[col]["center"]
            s = robust[col]["scale"]
            if s != 0: X_scaled[col] = (X_scaled[col] - c) / s
        if "StandardScaler" in methods and col in standard:
            m = standard[col]["mean"]
            s = standard[col]["scale"]
            if s != 0: X_scaled[col] = (X_scaled[col] - m) / s

print("Computing Anomaly Scores...")
raw_scores = iso_forest.score_samples(X_scaled.values)
# In sklearn 1.x score_samples returns negative anomaly score.
# In train_v2_adapted.py: `if_scores = -iso_forest.score_samples(X)`
if_scores = -raw_scores

if_min, if_max = metadata["if_min"], metadata["if_max"]
scale_factor = 1.0 / (if_max - if_min) if (if_max - if_min) != 0 else 1.0
anomaly_scores = (if_scores - if_min) * scale_factor

# Create analysis dataframe
df = X_scaled.copy()
df['Anomaly_Score'] = anomaly_scores
df['Label'] = y_raw
df['Is_Attack'] = df['Label'].apply(lambda l: 0 if l == 'Benign' else 1)

# 1. Class-separation analysis
print("1. Class-separation analysis")
benign_scores = df[df['Is_Attack'] == 0]['Anomaly_Score']
attack_scores = df[df['Is_Attack'] == 1]['Anomaly_Score']

with open(os.path.join(output_dir, "phase7_1_results.txt"), "w") as f:
    f.write("=== Class Separation Analysis ===\n")
    f.write(f"Benign Anomaly Score - Mean: {benign_scores.mean():.4f}, Std: {benign_scores.std():.4f}\n")
    f.write(f"Attack Anomaly Score - Mean: {attack_scores.mean():.4f}, Std: {attack_scores.std():.4f}\n")
    
# Plot distribution
plt.figure(figsize=(10,6))
plt.hist(benign_scores, bins=50, alpha=0.5, label='Benign', density=True)
plt.hist(attack_scores, bins=50, alpha=0.5, label='Attack', density=True)
plt.title("Distribution of Anomaly Score by Class")
plt.xlabel("Anomaly Score")
plt.legend()
plt.savefig(os.path.join(output_dir, "anomaly_score_distribution.png"))

# 2. Correlation & Mutual Information
print("2. Correlation & Mutual Information")
corr = df['Anomaly_Score'].corr(df['Is_Attack'])
print(f"Correlation: {corr}")
# Sample for MI to save time
sample_df = df.sample(min(10000, len(df)), random_state=42)
mi = mutual_info_classif(sample_df[['Anomaly_Score']], sample_df['Is_Attack'])[0]

with open(os.path.join(output_dir, "phase7_1_results.txt"), "a") as f:
    f.write("\n=== Correlation & Mutual Information ===\n")
    f.write(f"Pearson Correlation with Label: {corr:.4f}\n")
    f.write(f"Mutual Information with Label: {mi:.4f}\n")

# 3. Incremental Predictive Value
print("3. Incremental Predictive Value")
# Train a lightweight model (RandomForest) with and without Anomaly Score
X_train, X_test, y_train, y_test = train_test_split(df.drop(['Label', 'Is_Attack'], axis=1), df['Is_Attack'], test_size=0.3, random_state=42)

clf_without = RandomForestClassifier(n_estimators=20, max_depth=10, random_state=42, n_jobs=-1)
clf_without.fit(X_train.drop('Anomaly_Score', axis=1), y_train)
preds_without = clf_without.predict_proba(X_test.drop('Anomaly_Score', axis=1))[:, 1]
auc_without = roc_auc_score(y_test, preds_without)
f1_without = f1_score(y_test, preds_without > 0.5)

clf_with = RandomForestClassifier(n_estimators=20, max_depth=10, random_state=42, n_jobs=-1)
clf_with.fit(X_train, y_train)
preds_with = clf_with.predict_proba(X_test)[:, 1]
auc_with = roc_auc_score(y_test, preds_with)
f1_with = f1_score(y_test, preds_with > 0.5)

# Calculate feature importance
importances = clf_with.feature_importances_
feature_names = X_train.columns
imp_df = pd.DataFrame({'Feature': feature_names, 'Importance': importances}).sort_values('Importance', ascending=False)
anomaly_rank = imp_df.index.get_loc(imp_df[imp_df['Feature'] == 'Anomaly_Score'].index[0]) + 1

with open(os.path.join(output_dir, "phase7_1_results.txt"), "a") as f:
    f.write("\n=== Incremental Predictive Value ===\n")
    f.write(f"Without Anomaly Score - AUC: {auc_without:.4f}, F1: {f1_without:.4f}\n")
    f.write(f"With Anomaly Score    - AUC: {auc_with:.4f}, F1: {f1_with:.4f}\n")
    f.write(f"Difference            - AUC: {auc_with - auc_without:+.4f}, F1: {f1_with - f1_without:+.4f}\n")
    f.write(f"\nAnomaly_Score Feature Importance Rank: {anomaly_rank} out of {len(feature_names)}\n")

print("Analysis complete. Results written to output directory.")

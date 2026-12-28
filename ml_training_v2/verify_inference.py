import pickle
import numpy as np
import pandas as pd
import json

output_dir = 'export'
# The pickels might be in models_v2/ or export/
import os

model_dir = 'export' if os.path.exists('export/scaler_v2.pkl') else 'models_v2'
if not os.path.exists(f"{model_dir}/scaler_v2.pkl"):
    print(f"Could not find scaler_v2.pkl in {model_dir}")
    exit(1)

with open(f"{model_dir}/scaler_v2.pkl", 'rb') as f:
    scaler = pickle.load(f)
with open(f"{model_dir}/xgboost_model_v2.pkl", 'rb') as f:
    xgb = pickle.load(f)
with open(f"{model_dir}/isolation_forest_v2.pkl", 'rb') as f:
    iso = pickle.load(f)
with open(f"{model_dir}/feature_list_v2.json", 'r') as f:
    feature_names = json.load(f)
with open(f"{model_dir}/label_encoder_v2.pkl", 'rb') as f:
    le = pickle.load(f)

# The raw feature vector from the ONOS logs
raw_features = [30000.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 66.66666666666667, 30000.0, 0.0, 30000.0, 30000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 30000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 24.0, 20.0, 33.333333333333336, 33.333333333333336, 0.0, 0.0, 0.0]

# XGBoost requires a pandas dataframe with the exact feature names!
# Wait, the feature list in Java might not exactly match the JSON names, but the order should match.
# In Java: pmmlArgs is built in order or by name? PMML maps by name. 
# But in Python, let's just make a dataframe.
df_raw = pd.DataFrame([raw_features], columns=feature_names[:40])

# 1. Python + scaler
print("=== 1. Python WITH Scaler ===")
scaled_features = scaler.transform(df_raw)
df_scaled = pd.DataFrame(scaled_features, columns=df_raw.columns)

# IF Score
if_score = iso.decision_function(df_scaled)[0]
print(f"Isolation Forest Score (Scaled): {if_score}")

# Normalize IF Score (just a rough min/max if we had it, but in training they might not pass IF to XGBoost? Wait, does XGBoost take IF score as a feature?)
# Let's check feature_names. Does it have 41 features?
print(f"Expected features for XGB: {len(xgb.feature_names_in_) if hasattr(xgb, 'feature_names_in_') else 'Unknown'}")
if True:
    df_scaled['anomaly_score'] = if_score
    df_raw_xgb = df_raw.copy()
    df_raw_xgb['anomaly_score'] = if_score

xgb_pred = xgb.predict(df_scaled)
xgb_prob = xgb.predict_proba(df_scaled)[0]
print(f"XGBoost Prediction (Scaled): {le.inverse_transform(xgb_pred)[0]}")
print(f"XGBoost Confidence (Scaled): {max(xgb_prob)}")

# 2. Python WITHOUT scaler
print("\n=== 2. Python WITHOUT Scaler ===")
if_score_raw = iso.decision_function(df_raw)[0]
print(f"Isolation Forest Score (Raw): {if_score_raw}")

if True:
    df_raw_xgb['anomaly_score'] = if_score_raw

xgb_pred_raw = xgb.predict(df_raw_xgb)
xgb_prob_raw = xgb.predict_proba(df_raw_xgb)[0]
print(f"XGBoost Prediction (Raw): {le.inverse_transform(xgb_pred_raw)[0]}")
print(f"XGBoost Confidence (Raw): {max(xgb_prob_raw)}")


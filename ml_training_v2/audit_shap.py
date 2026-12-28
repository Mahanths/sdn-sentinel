import pickle
import numpy as np
import pandas as pd
import json
import shap
import ast

model_dir = 'export'
import os
if not os.path.exists('export/scaler_v2.pkl'):
    model_dir = 'models_v2'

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

# Hardcode 3 flows extracted from logs:
# Flow 1: 0 duration
f1 = [0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0, 20.0, 10000.0, 10000.0, 0.0, 0.0, 0.0]
# Flow 2: 1000 duration
f2 = [1000.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 2000.0, 1000.0, 0.0, 1000.0, 1000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0, 20.0, 1000.0, 1000.0, 0.0, 0.0, 0.0]
# Flow 3: 3000 duration
f3 = [3000.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 666.6666666666666, 3000.0, 0.0, 3000.0, 3000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 3000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0, 20.0, 333.3333333333333, 333.3333333333333, 0.0, 0.0, 0.0]

df_raw = pd.DataFrame([f1, f2, f3], columns=feature_names[:40])
df_scaled = pd.DataFrame(scaler.transform(df_raw), columns=df_raw.columns)

# Get IF scores
if_scores = iso.decision_function(df_scaled)
# Simulate normalization used in Java (assuming ifMin=0.314, ifMax=0.749 from recent logs)
normalized_if = np.clip((if_scores - 0.3140054) / (0.7494057 - 0.3140054), 0.0, 1.0)

df_scaled['anomaly_score'] = normalized_if

# SHAP Explainer
explainer = shap.TreeExplainer(xgb)
shap_values = explainer.shap_values(df_scaled)

feature_names_41 = feature_names[:40] + ["anomaly_score"]

for i, f in enumerate(["Flow 1 (0ms)", "Flow 2 (1ms)", "Flow 3 (3ms)"]):
    print(f"\n=== SHAP Values for {f} ===")
    pred_idx = np.argmax(xgb.predict_proba(df_scaled.iloc[[i]])[0])
    print(f"Prediction: {le.inverse_transform([pred_idx])[0]}")
    # shap_values is a list for multiclass, or a matrix for binary/multiclass depending on XGBoost version
    if isinstance(shap_values, list):
        sv = shap_values[pred_idx][i]
    else:
        # Some versions return 3D array (samples, features, classes)
        if len(shap_values.shape) == 3:
            sv = shap_values[i, :, pred_idx]
        else:
            sv = shap_values[i]
            
    df_sv = pd.DataFrame({'Feature': feature_names_41, 'SHAP Value': sv, 'Feature Value (Scaled)': df_scaled.iloc[i].values})
    # Sort by absolute SHAP value
    df_sv['Abs_SHAP'] = df_sv['SHAP Value'].abs()
    df_sv = df_sv.sort_values(by='Abs_SHAP', ascending=False)
    print(df_sv[['Feature', 'SHAP Value', 'Feature Value (Scaled)']].head(10).to_string(index=False))


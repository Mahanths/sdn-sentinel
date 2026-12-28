import pickle
import numpy as np
import pandas as pd
import json

output_dir = 'export'
import os
model_dir = 'export' if os.path.exists('export/scaler_v2.pkl') else 'models_v2'

with open(f"{model_dir}/xgboost_model_v2.pkl", 'rb') as f:
    xgb = pickle.load(f)
with open(f"{model_dir}/feature_list_v2.json", 'r') as f:
    feature_names = json.load(f)
    if len(feature_names) == 40:
        feature_names.append("anomaly_score")

importances = xgb.feature_importances_
df_imp = pd.DataFrame({'Feature': feature_names, 'Importance': importances})
df_imp = df_imp.sort_values(by='Importance', ascending=False)
print("=== Top XGBoost Feature Importances ===")
print(df_imp.head(40).to_string(index=False))

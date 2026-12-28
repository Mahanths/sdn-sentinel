import pickle
import numpy as np
import pandas as pd

model_dir = 'export'
import os
if not os.path.exists('export/scaler_v2.pkl'):
    model_dir = 'models_v2'

with open(f"{model_dir}/scaler_v2.pkl", 'rb') as f:
    scaler = pickle.load(f)
with open(f"{model_dir}/isolation_forest_v2.pkl", 'rb') as f:
    iso = pickle.load(f)
with open(f"{model_dir}/feature_list_v2.json", 'r') as f:
    import json
    feature_names = json.load(f)[:40]

f1 = [0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0, 20.0, 10000.0, 10000.0, 0.0, 0.0, 0.0]
f2 = [1000.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 2000.0, 1000.0, 0.0, 1000.0, 1000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0, 20.0, 1000.0, 1000.0, 0.0, 0.0, 0.0]
f3 = [3000.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 666.6666666666666, 3000.0, 0.0, 3000.0, 3000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 3000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 20.0, 20.0, 333.3333333333333, 333.3333333333333, 0.0, 0.0, 0.0]

df_raw = pd.DataFrame([f1, f2, f3], columns=feature_names)
df_scaled = pd.DataFrame(scaler.transform(df_raw), columns=df_raw.columns)

if_scores = iso.decision_function(df_scaled)
print(f"IF Scores: {if_scores}")


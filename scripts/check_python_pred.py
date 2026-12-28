import pandas as pd
import numpy as np
import xgboost as xgb
import joblib

# Load the model
model = joblib.load('/home/mahanth-s/sdnproject/ml_training_v2/models_v2/xgboost_model_v2.pkl')
scaler = joblib.load('/home/mahanth-s/sdnproject/ml_training_v2/models_v2/scaler_v2.pkl')
iso = joblib.load('/home/mahanth-s/sdnproject/ml_training_v2/models_v2/isolation_forest_v2.pkl')
label_encoder = joblib.load('/home/mahanth-s/sdnproject/ml_training_v2/models_v2/label_encoder_v2.pkl')

import json

with open('/home/mahanth-s/sdnproject/ml_training_v2/models_v2/feature_list_v2.json', 'r') as f:
    feature_names = json.load(f)

# The raw features from the Java pipeline log
raw_features = [0.0, 505.60619414437303, 0.0, 0.0, 0.0, 0.0, 1000000.0, 20.0, 264.41036488630334, 0.0, 0.0, 3783.0, 0.0, 0.0, 0.0, 0.0, 3000.0, 5674.0, 3000.0, 0.0, 383.852130758614, 1000000.0, 176.2735765908693, 1891.0, 42340.0, 0.0, 3783.0, 0.0, 0.0, 0.0, 0.0, 0.0, 444.6602389963891, 75660.0, 529.1005291005296, 0.0, 0.0, 0.0, 0.0, 0.0]

df = pd.DataFrame([raw_features], columns=feature_names)

# Scale
df_scaled = pd.DataFrame(scaler.transform(df), columns=feature_names)

# Anomaly score
iso_scores = iso.decision_function(df_scaled)
df_scaled['Anomaly_Score'] = iso_scores

# XGBoost prediction
probs = model.predict_proba(df_scaled)
pred = model.predict(df_scaled)

print("XGBoost Probabilities:", probs)
print("Predicted Class Index:", pred[0])
print("Predicted Class Label:", label_encoder.inverse_transform(pred)[0])

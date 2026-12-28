import pickle
import numpy as np
import json
import xgboost as xgb
import os

print("Loading XGBoost model...")
with open("/home/mahanth-s/sdnproject/ml_training_v2/models_v2/xgboost_model_v2.pkl", "rb") as f:
    xgb_model = pickle.load(f)
    
print("Loading LabelEncoder...")
with open("/home/mahanth-s/sdnproject/ml_training_v2/models_v2/label_encoder_v2.pkl", "rb") as f:
    le = pickle.load(f)

print("Loading Scaler...")
with open("/home/mahanth-s/sdnproject/ml_training_v2/models_v2/scaler_v2.pkl", "rb") as f:
    scaler = pickle.load(f)

# The raw features extracted by Java for Slowloris
raw_features = [8024000.0, 13.0, 4.0, 1528.0, 296.0, 175.0, 66.0, 117.53846153846153, 52.5889966067291, 74.0, 74.0, 74.0, 0.0, 227.3180458624128, 2.1186440677966103, 501500.00000000006, 835245.1935409944, 3264000.0, 0.0, 8024000.0, 668666.6666666667, 910702.7589458128, 3264000.0, 0.0, 8024000.0, 2333333.3333333335, 1526870.7651053292, 3999000.0, 1000000.0, 7.0, 0.0, 0.0, 0.0, 692.0, 240.0, 1.6201395812562316, 0.49850448654037893, 66.0, 175.0, 107.29411764705883]

# Scale features
X_scaled = scaler.transform([raw_features])

# Let's test with different anomaly scores (x41)
print("\n--- Testing Predictions ---")
for anomaly_score in [0.0, 0.1, 0.5, 0.9, 1.0]:
    X_combined = np.column_stack([X_scaled, [anomaly_score]])
    pred_idx = xgb_model.predict(X_combined)[0]
    pred_label = le.inverse_transform([pred_idx])[0]
    
    probas = xgb_model.predict_proba(X_combined)[0]
    conf = probas[pred_idx]
    
    print(f"AnomalyScore={anomaly_score:.1f} -> Predicted: {pred_label} (Class {pred_idx}) | Confidence: {conf:.4f}")


import pandas as pd
import json
import numpy as np

from brain.inference_engine import SentinelInferenceEngine
engine = SentinelInferenceEngine()
engine.load_models()

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)
    prep_features = prep_meta["feature_order"]

df = pd.read_csv("runtime_dataset/csv/attack_session.csv", low_memory=False)
df = df[df["TrafficLabel"] == "ATTACK"].copy()

print(f"Total GOOD attack rows: {len(df)}")

X_raw = pd.DataFrame()
for i, feat_name in enumerate(prep_features):
    X_raw[feat_name] = df[f"Feature{i+1:02d}"]

X_raw = X_raw.apply(pd.to_numeric, errors='coerce')
X_raw.fillna(0, inplace=True)

X_scaled = engine.preprocessor.transform(X_raw)
raw_score = -engine.iso_forest.score_samples(X_scaled)
norm_score = engine.score_scaler.transform(raw_score.reshape(-1, 1)).flatten()
norm_score = np.clip(norm_score, 0.0, 1.0)
X_aug = np.hstack([X_scaled, norm_score.reshape(-1, 1)])
attack_prob = engine.xgb_model.predict_proba(X_aug)[:, 1]
pred_class = (attack_prob >= 0.5).astype(int)

attack = np.sum(pred_class)
total = len(df)
normal = total - attack

print(f"Attack Predictions: {attack} ({(attack/total)*100:.2f}%)")
print(f"Normal Predictions: {normal} ({(normal/total)*100:.2f}%)")


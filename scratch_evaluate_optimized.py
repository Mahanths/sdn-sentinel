import pandas as pd
import json
import logging
import os
import numpy as np
from time import time

from brain.inference_engine import SentinelInferenceEngine

engine = SentinelInferenceEngine()
engine.load_models()

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)
    prep_features = prep_meta["feature_order"]

def evaluate_fast(filepath, name):
    print(f"\n{'='*50}\nEvaluating {name}: {filepath}\n{'='*50}")
    start = time()
    
    # Read entire CSV
    df = pd.read_csv(filepath, low_memory=False)
    
    # Extract just the 40 features
    X_raw = pd.DataFrame()
    for i, feat_name in enumerate(prep_features):
        col_name = f"Feature{i+1:02d}"
        if col_name in df.columns:
            X_raw[feat_name] = df[col_name]
        else:
            print(f"ERROR: Missing {col_name} in dataset!")
            return
            
    print(f"Extracted {X_raw.shape[1]} features for {X_raw.shape[0]} rows. Memory: {X_raw.memory_usage().sum() / 1024 / 1024:.2f} MB")
    
    # Ensure numerical types
    X_raw = X_raw.apply(pd.to_numeric, errors='coerce')
    X_raw.fillna(0, inplace=True)
    
    t0 = time()
    # 1. Preprocess
    X_scaled = engine.preprocessor.transform(X_raw)
    
    # 2. ISO Forest
    raw_score = -engine.iso_forest.score_samples(X_scaled)
    norm_score = engine.score_scaler.transform(raw_score.reshape(-1, 1)).flatten()
    
    # Bound norm_score like predict_vector does
    norm_score = np.clip(norm_score, 0.0, 1.0)
    
    # 3. Augment to 41 features
    X_aug = np.hstack([X_scaled, norm_score.reshape(-1, 1)])
    
    # 4. XGBoost
    attack_prob = engine.xgb_model.predict_proba(X_aug)[:, 1]
    
    # 5. Calculate results
    pred_class = (attack_prob >= 0.5).astype(int)
    
    # Confidence calculation
    raw_confidence = np.where(pred_class == 1, attack_prob, 1.0 - attack_prob)
    adjusted_conf = raw_confidence * (1.0 - norm_score)
    confidence = np.clip(adjusted_conf, 0.0, 0.99)
    
    # Statistics
    total = len(df)
    attack = np.sum(pred_class)
    normal = total - attack
    
    t1 = time()
    print(f"--- Results for {name} ---")
    print(f"Time Taken : {t1 - start:.2f}s (Processing: {t1 - t0:.2f}s)")
    print(f"Total Rows : {total}")
    print(f"Normal     : {normal} ({(normal/total)*100:.2f}%)")
    print(f"Attack     : {attack} ({(attack/total)*100:.2f}%)")
    
    print(f"Anomaly Score - Mean: {np.mean(norm_score):.4f}, Min: {np.min(norm_score):.4f}, Max: {np.max(norm_score):.4f}")
    print(f"Confidence    - Mean: {np.mean(confidence):.4f}, Min: {np.min(confidence):.4f}, Max: {np.max(confidence):.4f}")

evaluate_fast("runtime_dataset/csv/benign_session.csv", "Historical Benign")
evaluate_fast("runtime_dataset/csv/attack_session.csv", "Historical Attack")

import sys
import os
import json
import numpy as np
import pandas as pd
import joblib
import xgboost as xgb

sys.path.append("/home/mahanth-s/sdnproject")
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor

def main():
    features = [4.8911E7, 4399.0, 0.0, 281536.0, 0.0, 64.0, 64.0, 64.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5756.087587659217, 89.93886855717527, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 4.8911E7, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 87980.0, 0.0, 89.93886855717527, 0.0, 64.0, 64.0, 64.0]
    
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    preprocessor = SDNPreprocessor(metadata_dir=os.path.join(base_dir, "preprocessor"))
    preprocessor.load()
    
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(os.path.join(base_dir, "models", "xgboost_model.json"))
    
    feature_names = preprocessor.feature_list
    flow_dict = dict(zip(feature_names, features))
    df = pd.DataFrame([flow_dict])
    X_scaled = preprocessor.transform(df)
    
    scores = np.arange(0.0, 1.05, 0.05)
    
    results = []
    
    for score in scores:
        X_aug = np.hstack([X_scaled, np.array([[score]])])
        prob = xgb_model.predict_proba(X_aug)[0]
        p_benign = prob[0]
        p_attack = prob[1]
        pred_class = "ATTACK" if p_attack >= 0.5 else "BENIGN"
        margin = p_attack - p_benign
        results.append((score, p_attack, p_benign, pred_class, margin))
        
    print("# Phase 1: Anomaly-Score Sensitivity Analysis\n")
    print("| Anomaly Score | P(Attack) | P(Benign) | Predicted Class | Decision Margin |")
    print("|---------------|-----------|-----------|-----------------|-----------------|")
    
    min_attack = 1.0
    max_attack = 0.0
    flip_threshold = None
    last_class = results[0][3]
    
    for r in results:
        score, p_attack, p_benign, pred_class, margin = r
        print(f"| {score:.2f}          | {p_attack:.4f}    | {p_benign:.4f}    | {pred_class:15} | {margin:+.4f}         |")
        
        if p_attack > max_attack: max_attack = p_attack
        if p_attack < min_attack: min_attack = p_attack
        if pred_class != last_class and flip_threshold is None:
            flip_threshold = score
        last_class = pred_class
        
    delta_p_attack = max_attack - min_attack
    
    print("\n## ASCII Plot: Attack Probability vs Anomaly Score")
    for r in results:
        score = r[0]
        p_attack = r[1]
        stars = int(p_attack * 50)
        print(f"{score:.2f} | {'*' * stars} ({p_attack:.4f})")
        
    print("\n## Success Criteria Metrics")
    print(f"1. **Maximum ΔP(Attack)**: {delta_p_attack:.4f}")
    print(f"2. **Prediction Flip Threshold**: {'None' if flip_threshold is None else f'{flip_threshold:.2f}'}")
    
    if delta_p_attack < 0.05:
        sensitivity = "Negligible"
    elif delta_p_attack < 0.15:
        sensitivity = "Low"
    elif delta_p_attack < 0.35:
        sensitivity = "Moderate"
    else:
        sensitivity = "High"
        
    print(f"3. **Sensitivity Classification**: {sensitivity}")

if __name__ == "__main__":
    main()

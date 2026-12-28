import sys
import os
import json
import numpy as np
import pandas as pd
import xgboost as xgb

sys.path.append("/home/mahanth-s/sdnproject")
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    preprocessor = SDNPreprocessor(metadata_dir=os.path.join(base_dir, "preprocessor"))
    preprocessor.load()
    
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(os.path.join(base_dir, "models", "xgboost_model.json"))
    
    with open(os.path.join(base_dir, "preprocessor", "preprocessing_metadata.json")) as f:
        meta = json.load(f)
        
    medians = meta["feature_medians"]
    
    # Base Runtime Features
    features_raw = [4.8911E7, 4399.0, 0.0, 281536.0, 0.0, 64.0, 64.0, 64.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5756.087587659217, 89.93886855717527, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 4.8911E7, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 87980.0, 0.0, 89.93886855717527, 0.0, 64.0, 64.0, 64.0]
    feature_names = preprocessor.feature_list
    flow_dict_base = dict(zip(feature_names, features_raw))
    
    def predict_flow(flow, anomaly_score=0.6865):
        df = pd.DataFrame([flow])
        X_scaled = preprocessor.transform(df)
        X_aug = np.hstack([X_scaled, np.array([[anomaly_score]])])
        prob = xgb_model.predict_proba(X_aug)[0]
        return prob[1] # Return P(Attack)
        
    base_prob = predict_flow(flow_dict_base)
    
    print("# Phase 2: Feature Sensitivity & LOFO Ablation\n")
    print("## A. Feature Sweep (Continuous)\n")
    
    sweeps = {
        "Init Fwd Win Byts": [0, 8192, 14600, 29200, 65535],
        "Fwd Packet Length Max": [0, 64, 128, 512, 1500],
        "Fwd Seg Size Min": [0, 20, 32, 64],
        "Pkt Size Avg": [0, 64, 128, 512, 1500]
    }
    
    for feat, values in sweeps.items():
        print(f"### Sweep: {feat}")
        print("| Value | P(Attack) | P(Benign) | Predicted |")
        print("|-------|-----------|-----------|-----------|")
        for val in values:
            test_flow = flow_dict_base.copy()
            test_flow[feat] = val
            p_attack = predict_flow(test_flow)
            p_benign = 1 - p_attack
            pred = "ATTACK" if p_attack > 0.5 else "BENIGN"
            print(f"| {val:<5} | {p_attack:.4f}    | {p_benign:.4f}    | {pred:<9} |")
        print("")
        
    print("## B. Leave-One-Feature-Out (LOFO) Ablation\n")
    
    # Top SHAP features from Phase 7 + Anomaly Score
    top_features = ["Init Fwd Win Byts", "Fwd Packet Length Max", "Fwd Seg Size Min", 
                   "Pkt Size Avg", "Bwd IAT Max", "Fwd Header Len", "Fwd Packets/s", "Fwd Packet Length Min"]
                   
    lofo_results = []
    
    for feat in top_features:
        test_flow = flow_dict_base.copy()
        test_flow[feat] = medians[feat]
        p_attack = predict_flow(test_flow)
        delta = p_attack - base_prob
        lofo_results.append((feat, delta, p_attack))
        
    # Anomaly Score LOFO (replace 0.6865 with training median 0.22)
    p_attack_ano = predict_flow(flow_dict_base, anomaly_score=0.22)
    lofo_results.append(("Anomaly_Score", p_attack_ano - base_prob, p_attack_ano))
    
    lofo_results.sort(key=lambda x: abs(x[1]), reverse=True)
    
    print(f"Base P(Attack): {base_prob:.4f}\n")
    print("| Rank | Feature | ΔP(Attack) | New P(Attack) |")
    print("|------|---------|------------|---------------|")
    for idx, (feat, delta, new_p) in enumerate(lofo_results):
        print(f"| {idx+1:<4} | {feat:<20} | {delta:+.4f}     | {new_p:.4f}        |")

if __name__ == "__main__":
    main()

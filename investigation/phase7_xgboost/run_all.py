import sys
import os
import json
import numpy as np
import pandas as pd
import xgboost as xgb
import joblib

sys.path.append("/home/mahanth-s/sdnproject")
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor

def get_mapping():
    java_names = [
        "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
        "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean",
        "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean",
        "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean",
        "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot",
        "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max",
        "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
        "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s",
        "Bwd Pkts/s", "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean"
    ]
    
    with open('/home/mahanth-s/sdnproject/ml_training_v2/reports/phase1_6/feature_mapping.json') as f:
        master_map = json.load(f)
        
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    preprocessor = SDNPreprocessor(metadata_dir=os.path.join(base_dir, "preprocessor"))
    preprocessor.load()
    
    # We want a map from java_names -> preprocessor names
    # Wait, some java names might map to something that is NOT in preprocessor list (e.g. dropped)
    # And some preprocessor features might not be in java names? No, the Java vector has 40.
    
    # Let's map parquet columns to preprocessor columns
    # Actually, in Phase 1/2 we have a 40-element array. We can zip it with java_names to create a dictionary.
    # Then we map the keys of that dictionary using master_map.
    # Then we just pass the resulting dictionary (as a DataFrame) to the preprocessor. The preprocessor will automatically pull the ones it needs!
    return java_names, master_map, preprocessor

def run_phase1(java_names, master_map, preprocessor, xgb_model):
    print("# Phase 1: Anomaly-Score Sensitivity Analysis\n")
    features_raw = [4.8911E7, 4399.0, 0.0, 281536.0, 0.0, 64.0, 64.0, 64.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5756.087587659217, 89.93886855717527, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 4.8911E7, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 87980.0, 0.0, 89.93886855717527, 0.0, 64.0, 64.0, 64.0]
    
    # Safely construct the dataframe using the java names mapping
    flow_dict = dict(zip(java_names, features_raw))
    mapped_dict = {master_map.get(k, k): v for k, v in flow_dict.items()}
    df = pd.DataFrame([mapped_dict])
    
    # Missing columns will be imputed by SDNPreprocessor, but since the 40 raw features cover everything, it should be fine.
    X_scaled = preprocessor.transform(df)
    
    scores = np.arange(0.0, 1.05, 0.05)
    results = []
    
    for score in scores:
        X_aug = np.hstack([X_scaled, np.array([[score]])])
        prob = xgb_model.predict_proba(X_aug)[0]
        results.append((score, prob[1], prob[0], "ATTACK" if prob[1] >= 0.5 else "BENIGN", prob[1] - prob[0]))
        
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
        if pred_class != last_class and flip_threshold is None: flip_threshold = score
        last_class = pred_class
        
    delta_p_attack = max_attack - min_attack
    print("\n## ASCII Plot: Attack Probability vs Anomaly Score")
    for r in results:
        print(f"{r[0]:.2f} | {'*' * int(r[1] * 50)} ({r[1]:.4f})")
        
    print("\n## Success Criteria Metrics")
    print(f"1. **Maximum ΔP(Attack)**: {delta_p_attack:.4f}")
    print(f"2. **Prediction Flip Threshold**: {'None' if flip_threshold is None else f'{flip_threshold:.2f}'}")
    if delta_p_attack < 0.05: sensitivity = "Negligible"
    elif delta_p_attack < 0.15: sensitivity = "Low"
    elif delta_p_attack < 0.35: sensitivity = "Moderate"
    else: sensitivity = "High"
    print(f"3. **Sensitivity Classification**: {sensitivity}\n")

def run_phase2(java_names, master_map, preprocessor, xgb_model):
    print("# Phase 2: Feature Sensitivity & LOFO Ablation\n")
    features_raw = [4.8911E7, 4399.0, 0.0, 281536.0, 0.0, 64.0, 64.0, 64.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5756.087587659217, 89.93886855717527, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 4.8911E7, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 87980.0, 0.0, 89.93886855717527, 0.0, 64.0, 64.0, 64.0]
    flow_dict_base = dict(zip(java_names, features_raw))
    mapped_base = {master_map.get(k, k): v for k, v in flow_dict_base.items()}
    
    def predict_flow(mapped_flow, anomaly_score=0.6865):
        df = pd.DataFrame([mapped_flow])
        X_scaled = preprocessor.transform(df)
        X_aug = np.hstack([X_scaled, np.array([[anomaly_score]])])
        prob = xgb_model.predict_proba(X_aug)[0]
        return prob[1]
        
    base_prob = predict_flow(mapped_base)
    
    print("## A. Feature Sweep (Continuous)\n")
    # Sweeps on raw names!
    sweeps = {
        "Init Fwd Win Byts": [0, 8192, 14600, 29200, 65535], # Note: In java array this doesn't exist? Wait, it does not exist in Java array! 
        # Ah, in java array, Init Fwd Win Byts is NOT collected!
        # This explains EVERYTHING. If it is NOT collected, it was imputed with Median by SDNPreprocessor!
        # Wait, if Init Fwd Win Byts is missing from the 40 raw features, then the median is used!
        "Fwd Pkt Len Max": [0, 64, 128, 512, 1500],
        "Fwd Pkts/s": [0, 10, 100, 1000],
        "Pkt Len Mean": [0, 64, 128, 512, 1500]
    }
    
    for feat, values in sweeps.items():
        if feat not in java_names:
            print(f"### Sweep: {feat} (NOT IN JAVA CAPTURE - IMPUTED)")
            continue
        print(f"### Sweep: {feat}")
        print("| Value | P(Attack) | P(Benign) | Predicted |")
        print("|-------|-----------|-----------|-----------|")
        for val in values:
            test_mapped = mapped_base.copy()
            norm_name = master_map.get(feat, feat)
            test_mapped[norm_name] = val
            p_attack = predict_flow(test_mapped)
            print(f"| {val:<5} | {p_attack:.4f}    | {1-p_attack:.4f}    | {'ATTACK' if p_attack>0.5 else 'BENIGN':<9} |")
        print("")
        
    print("## B. Leave-One-Feature-Out (LOFO) Ablation\n")
    # Top features from SHAP
    top_features_norm = ["Init Fwd Win Byts", "Fwd Packet Length Max", "Fwd Seg Size Min", 
                   "Pkt Size Avg", "Bwd IAT Max", "Fwd Header Len", "Fwd Packets/s", "Fwd Packet Length Min"]
                   
    medians = preprocessor.feature_medians
    lofo_results = []
    for feat_norm in top_features_norm:
        if feat_norm not in preprocessor.feature_list: continue
        test_mapped = mapped_base.copy()
        test_mapped[feat_norm] = medians[feat_norm]
        p_attack = predict_flow(test_mapped)
        lofo_results.append((feat_norm, p_attack - base_prob, p_attack))
        
    p_attack_ano = predict_flow(mapped_base, anomaly_score=0.22)
    lofo_results.append(("Anomaly_Score", p_attack_ano - base_prob, p_attack_ano))
    lofo_results.sort(key=lambda x: abs(x[1]), reverse=True)
    
    print(f"Base P(Attack): {base_prob:.4f}\n")
    print("| Rank | Feature | ΔP(Attack) | New P(Attack) |")
    print("|------|---------|------------|---------------|")
    for idx, (feat, delta, new_p) in enumerate(lofo_results):
        print(f"| {idx+1:<4} | {feat:<20} | {delta:+.4f}     | {new_p:.4f}        |")
    print("")

def run_phase3(master_map, preprocessor, xgb_model):
    print("# Phase 3: Multiple Real Runtime Attack Evaluation\n")
    df = pd.read_parquet("/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Combined_Scored_v3.parquet")
    
    # We rename the parquet columns using the master map (it works for 'Fwd Pkt Len Max' -> 'Fwd Packet Length Max')
    df.rename(columns=master_map, inplace=True)
    
    attacks = df[df["Label"] != "BENIGN"]
    attack_types = attacks["Attack_Type"].unique() if "Attack_Type" in df.columns else attacks["Label"].unique()
    
    print("Available Attack Types:", attack_types)
    print("\n| Attack Type | IF Score | P(Attack) | Prediction |")
    print("|-------------|----------|-----------|------------|")
    
    for at in attack_types:
        sample = attacks[attacks["Attack_Type"] == at].sample(1, random_state=42) if "Attack_Type" in df.columns else attacks[attacks["Label"] == at].sample(1, random_state=42)
        X_raw = sample[preprocessor.feature_list] # This now grabs the correct columns!
        X_scaled = preprocessor.transform(X_raw)
        
        dataset_score = sample["IF_Anomaly_Score"].values[0]
        X_aug = np.hstack([X_scaled, np.array([[dataset_score]])])
        
        prob = xgb_model.predict_proba(X_aug)[0]
        print(f"| {at[:11]:<11} | {dataset_score:.4f}   | {prob[1]:.4f}    | {'ATTACK' if prob[1]>0.5 else 'BENIGN':<10} |")

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(os.path.join(base_dir, "models", "xgboost_model.json"))
    
    java_names, master_map, preprocessor = get_mapping()
    
    run_phase1(java_names, master_map, preprocessor, xgb_model)
    run_phase2(java_names, master_map, preprocessor, xgb_model)
    run_phase3(master_map, preprocessor, xgb_model)

if __name__ == "__main__":
    main()

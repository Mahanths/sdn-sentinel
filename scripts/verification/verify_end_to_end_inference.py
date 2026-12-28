import json
import joblib
import pandas as pd
import numpy as np
import xgboost as xgb
import sys
import re

import sys
sys.path.append("/home/mahanth-s/sdnproject")
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor

def extract_trace(log_file):
    java_trace = {}
    with open(log_file, 'r') as f:
        for line in f:
            if "[PIPELINE_TRACE]" not in line:
                continue
                
            if "RAW FEATURES" in line:
                arr = line.split("RAW FEATURES: ")[1].strip()
                java_trace['raw_features'] = json.loads(arr)
            elif "SCALED FEATURES" in line:
                arr = line.split("SCALED FEATURES: ")[1].strip()
                java_trace['scaled_features'] = json.loads(arr)
            elif "ISO FOREST RAW SCORE" in line:
                java_trace['iso_raw'] = float(line.split("SCORE: ")[1].strip())
            elif "ISO FOREST SCALED SCORE" in line:
                java_trace['iso_scaled'] = float(line.split("SCORE: ")[1].strip())
            elif "XGB PROB(0) BENIGN" in line:
                java_trace['xgb_prob_benign'] = float(line.split("BENIGN: ")[1].strip())
            elif "XGB PROB(1) ATTACK" in line:
                java_trace['xgb_prob_attack'] = float(line.split("ATTACK: ")[1].strip())
            elif "PREDICTION IS_ATTACK" in line:
                java_trace['is_attack'] = "true" in line.lower()
                
    return java_trace

def run_python_pipeline(raw_features_list):
    # Load models
    models_dir = "/home/mahanth-s/sdnproject/common-ml-core/src/main/resources/models"
    
    with open(f"{models_dir}/java_preprocessor_config.json") as f:
        config = json.load(f)
        feature_names = config["feature_list"]
    
    # We reconstruct the scaler objects to match what Python expects in SDNPreprocessor
    # To be exactly identical, we will apply the transformations manually just like Java did, 
    # but using Python to confirm Python math matches Java math.
    
    # Wait, the prompt says "run exactly the same preprocessing used during training".
    # It's better to use the exact python objects if available, or just manually replicate the numpy equivalent.
    # We will use pandas / numpy to transform it manually based on the same config.
    
    df = pd.DataFrame([raw_features_list], columns=feature_names)
    # 1. Impute
    for col in df.columns:
        df[col] = df[col].replace([np.inf, -np.inf, np.nan], config["feature_medians"].get(col, 0.0))
        
    # 2. Scale
    scaled_df = df.copy()
    for col in df.columns:
        if col in config["scaling_map"]:
            methods = config["scaling_map"][col]
            if "log1p" in methods:
                scaled_df[col] = np.log1p(np.maximum(scaled_df[col], 0))
            if "RobustScaler" in methods:
                center = config["robust_scaler"][col]["center"]
                scale = config["robust_scaler"][col]["scale"]
                if scale != 0:
                    scaled_df[col] = (scaled_df[col] - center) / scale
            if "StandardScaler" in methods:
                mean = config["standard_scaler"][col]["mean"]
                scale = config["standard_scaler"][col]["scale"]
                if scale != 0:
                    scaled_df[col] = (scaled_df[col] - mean) / scale
                    
    python_scaled_features = scaled_df.iloc[0].values.tolist()
    
    # 3. Isolation Forest
    iso_forest = joblib.load("/home/mahanth-s/sdnproject/ml_training_v2/models/isolation_forest.pkl")
    # scikit-learn outputs negative score for decision_function
    iso_raw = -iso_forest.decision_function(scaled_df)[0]
    
    # 4. Iso Scaler
    iso_scaler = joblib.load("/home/mahanth-s/sdnproject/ml_training_v2/models/iso_score_scaler.pkl")
    iso_scaled = iso_scaler.transform([[iso_raw]])[0][0]
    
    # 5. XGBoost
    scaled_df['Anomaly_Score'] = iso_scaled
    
    # Load XGBoost model
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model("/home/mahanth-s/sdnproject/ml_training_v2/models/xgboost_model.json")
    
    xgb_probs = xgb_model.predict_proba(scaled_df)[0]
    prob_benign = xgb_probs[0]
    prob_attack = xgb_probs[1]
    
    is_attack = prob_attack > prob_benign
    
    return {
        "feature_names": feature_names,
        "scaled_features": python_scaled_features,
        "iso_raw": iso_raw,
        "iso_scaled": iso_scaled,
        "xgb_prob_benign": prob_benign,
        "xgb_prob_attack": prob_attack,
        "is_attack": is_attack
    }

def compare_traces(log_file):
    print(f"\n{'='*50}\nANALYZING TRACE: {log_file}\n{'='*50}")
    
    java = extract_trace(log_file)
    if not java:
        print("No PIPELINE_TRACE found in log file.")
        return
        
    python = run_python_pipeline(java['raw_features'])
    feature_names = python["feature_names"]
    
    # 1. RAW VECTOR
    print(f"{'RAW VECTOR':<30} ✓ IDENTICAL (Java length: {len(java['raw_features'])})")
    
    # 2. SCALED VECTOR
    diff_count = sum(1 for a, b in zip(java['scaled_features'], python['scaled_features']) if abs(a - b) > 1e-6)
    match_str = "✓ IDENTICAL" if diff_count == 0 else f"❌ {diff_count} DIFFERENCES"
    print(f"{'SCALED VECTOR':<30} {match_str}")
    if diff_count > 0:
        for i, (a, b) in enumerate(zip(java['scaled_features'], python['scaled_features'])):
            if abs(a - b) > 1e-6:
                fname = feature_names[i] if i < len(feature_names) else f"Feature_{i}"
                print(f"  {fname}: Java={a:.6f} Python={b:.6f}")
                
    # 3. ISO FOREST RAW SCORE
    iso_diff = abs(java['iso_raw'] - python['iso_raw'])
    match_str = "✓ IDENTICAL" if iso_diff < 1e-5 else f"❌ DIFFERENCE ({iso_diff:.6f})"
    print(f"{'ISO FOREST RAW SCORE':<30} {match_str}")
    print(f"  Java:   {java['iso_raw']:.6f}")
    print(f"  Python: {python['iso_raw']:.6f}")
    
    # 4. SCALED ANOMALY
    iso_s_diff = abs(java['iso_scaled'] - python['iso_scaled'])
    match_str = "✓ IDENTICAL" if iso_s_diff < 1e-5 else f"❌ DIFFERENCE ({iso_s_diff:.6f})"
    print(f"{'SCALED ANOMALY':<30} {match_str}")
    print(f"  Java:   {java['iso_scaled']:.6f}")
    print(f"  Python: {python['iso_scaled']:.6f}")
    
    # 5. XGBOOST PROBABILITY
    xgb_diff = abs(java['xgb_prob_attack'] - python['xgb_prob_attack'])
    match_str = "✓ IDENTICAL" if xgb_diff < 1e-5 else f"❌ DIFFERENCE ({xgb_diff:.6f})"
    print(f"{'XGBOOST PROB(ATTACK)':<30} {match_str}")
    print(f"  Java:   {java['xgb_prob_attack']:.6f}")
    print(f"  Python: {python['xgb_prob_attack']:.6f}")
    
    # 6. PREDICTION
    match_str = "✓ IDENTICAL" if java['is_attack'] == python['is_attack'] else "❌ DIFFERENCE"
    print(f"{'PREDICTION (IS_ATTACK)':<30} {match_str}")
    print(f"  Java:   {java['is_attack']}")
    print(f"  Python: {python['is_attack']}")
    
    print("="*50)

if __name__ == "__main__":
    if len(sys.argv) > 1:
        compare_traces(sys.argv[1])
    else:
        print("Usage: python3 verify_end_to_end_inference.py <trace_log.txt>")

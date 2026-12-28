import os
import json
import pickle
import numpy as np
import pandas as pd
import xgboost as xgb
from datetime import datetime

MODEL_DIR = "/home/mahanth-s/sdnproject/data/models"
DATA_DIR = "/home/mahanth-s/sdnproject/data/hybrid"
VERIFICATION_DIR = "/home/mahanth-s/sdnproject/data/verification"
FEATURE_LIST_PATH = os.path.join(MODEL_DIR, "feature_list_v3.json")

def generate_vectors():
    print("Loading feature list...")
    with open(FEATURE_LIST_PATH, "r") as f:
        feature_names = json.load(f)
        
    print("Loading Stage 9 (v3) pickle models...")
    with open(os.path.join(MODEL_DIR, "IsolationForest_v3.pkl"), "rb") as f:
        iforest = pickle.load(f)
    with open(os.path.join(MODEL_DIR, "XGBoost_v3.pkl"), "rb") as f:
        xgb_model = pickle.load(f)

    print("Loading data samples...")
    benign_df = pd.read_parquet(os.path.join(DATA_DIR, "Hybrid_Benign_v3.parquet"))
    attack_df = pd.read_parquet(os.path.join(DATA_DIR, "Hybrid_Attack_v3.parquet"))

    vectors = []
    vector_id = 1

    def process_samples(df, n_samples, label, category, duplicate=False):
        nonlocal vector_id
        if len(df) == 0:
            return
            
        samples = df.sample(n=min(n_samples, len(df)), random_state=42)
        X_raw = samples[feature_names].values
        
        # 1. Isolation Forest Inference
        scores = iforest.decision_function(X_raw)
        
        # 2. XGBoost Inference
        X_xgb = np.hstack([X_raw, scores.reshape(-1, 1)])
        predictions = xgb_model.predict(X_xgb)
        probabilities = xgb_model.predict_proba(X_xgb)
        
        for i in range(len(samples)):
            vec = {
                "id": vector_id,
                "label": label,
                "category": category,
                "features": X_raw[i].tolist(),
                "expected": {
                    "anomalyScore": float(scores[i]),
                    "prediction": int(predictions[i]),
                    "probabilities": probabilities[i].tolist()
                }
            }
            vectors.append(vec)
            vector_id += 1
            
            if duplicate and i < n_samples:
                # Add an exact duplicate to verify determinism
                dup_vec = dict(vec)
                dup_vec["id"] = vector_id
                dup_vec["category"] = category + "_duplicate"
                vectors.append(dup_vec)
                vector_id += 1

    print("Generating samples...")
    # 10 Benign
    process_samples(benign_df, 10, "BENIGN", "benign")
    
    # 10 Attack
    process_samples(attack_df, 10, "ATTACK", "attack")
    
    # 5 Edge-case (zero variance or extremes) - approximate by taking highest/lowest Flow Duration
    if len(benign_df) >= 5:
        edge_df = benign_df.nlargest(5, "Flow Duration")
        process_samples(edge_df, 5, "BENIGN", "edge_case")
        
    # 5 Random
    combined_df = pd.concat([benign_df, attack_df])
    process_samples(combined_df, 5, "MIXED", "random")
    
    # 5 Duplicated vectors (use first 5 of random again to generate duplicates)
    process_samples(combined_df, 5, "MIXED", "deterministic_test", duplicate=True)

    metadata = {
        "modelVersion": "v3",
        "generator": "generate_verification_vectors.py",
        "generatedAt": datetime.now().isoformat(),
        "featureCount": len(feature_names),
        "sampleCount": len(vectors)
    }

    output = {
        "metadata": metadata,
        "vectors": vectors
    }

    os.makedirs(VERIFICATION_DIR, exist_ok=True)
    out_path = os.path.join(VERIFICATION_DIR, "test_vectors.json")
    with open(out_path, "w") as f:
        json.dump(output, f, indent=2)
        
    print(f"✅ Generated {len(vectors)} verification vectors at {out_path}")

if __name__ == "__main__":
    generate_vectors()

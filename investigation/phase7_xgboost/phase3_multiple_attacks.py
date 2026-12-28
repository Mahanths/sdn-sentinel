import sys
import os
import pandas as pd
import numpy as np
import xgboost as xgb

sys.path.append("/home/mahanth-s/sdnproject")
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor
from v2_pipeline.data_loader_v2 import V2DataLoader

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    preprocessor = SDNPreprocessor(metadata_dir=os.path.join(base_dir, "preprocessor"))
    preprocessor.load()
    
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(os.path.join(base_dir, "models", "xgboost_model.json"))
    
    df = pd.read_parquet("/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Combined_Scored_v3.parquet")
    
    # Rename columns using V2DataLoader instance
    dl = V2DataLoader()
    df.rename(columns=dl.FEATURE_ALIASES, inplace=True)
    
    attacks = df[df["Label"] != "BENIGN"]
    if "Attack_Type" in df.columns:
        attack_types = attacks["Attack_Type"].unique()
    elif "Label" in df.columns:
        attack_types = attacks["Label"].unique()
        
    print("Available Attack Types:", attack_types)
    
    samples = []
    for at in attack_types:
        if "Attack_Type" in df.columns:
            sample = attacks[attacks["Attack_Type"] == at].sample(1, random_state=42)
        else:
            sample = attacks[attacks["Label"] == at].sample(1, random_state=42)
        samples.append((at, sample))
        
    print("\n| Attack Type | IF Score | P(Attack) | Prediction |")
    print("|-------------|----------|-----------|------------|")
    
    for at, sample in samples:
        X_raw = sample[preprocessor.feature_list]
        X_scaled = preprocessor.transform(X_raw)
        
        dataset_score = sample["IF_Anomaly_Score"].values[0]
        
        X_aug = np.hstack([X_scaled, np.array([[dataset_score]])])
        
        prob = xgb_model.predict_proba(X_aug)[0]
        p_attack = prob[1]
        pred = "ATTACK" if p_attack > 0.5 else "BENIGN"
        
        print(f"| {at[:11]:<11} | {dataset_score:.4f}   | {p_attack:.4f}    | {pred:<10} |")

if __name__ == "__main__":
    main()

import sys
import os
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
    
    iso_forest = joblib.load(os.path.join(base_dir, "models", "isolation_forest.pkl"))
    score_scaler = joblib.load(os.path.join(base_dir, "models", "iso_score_scaler.pkl"))
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(os.path.join(base_dir, "models", "xgboost_model.json"))
    
    feature_names = preprocessor.feature_list
    flow_dict = dict(zip(feature_names, features))
    
    df = pd.DataFrame([flow_dict])
    X = preprocessor.transform(df)
    
    raw_score = -iso_forest.score_samples(X)
    norm_score = score_scaler.transform(raw_score.reshape(-1, 1))[0][0]
    
    X_aug = np.hstack([X, np.array([[norm_score]])])
    prob = xgb_model.predict_proba(X_aug)[0]
    
    print(f"XGBoost Output (Python) with IF=0.6865:")
    print(f"Benign Prob: {prob[0]}")
    print(f"Attack Prob: {prob[1]}")
    
    # What if IF was 0.02 (like Java PMML)?
    X_aug_java = np.hstack([X, np.array([[0.020701022117125434]])])
    prob_java = xgb_model.predict_proba(X_aug_java)[0]
    
    print(f"\nXGBoost Output (Python) with IF=0.0207:")
    print(f"Benign Prob: {prob_java[0]}")
    print(f"Attack Prob: {prob_java[1]}")

if __name__ == "__main__":
    main()

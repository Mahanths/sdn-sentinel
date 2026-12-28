import sys
import os
import json
import numpy as np
import pandas as pd
import joblib
import pickle
import xgboost as xgb

sys.path.append("/home/mahanth-s/sdnproject")
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor

def main():
    features = [64.0, 0.0, 5756.087587659217, 64.0, 0.0, 64.0, 4.8911E7, 20.0, 11121.191450659388, 64.0, 0.0, 4399.0, 64.0, 4000.0, 64.0, 0.0, 22000.0, 89.93886855717527, 0.0, 64.0, 811.8976774864443, 0.0, 11121.191450659388, 0.0, -1.0, 0.0, 89.93886855717527, 0.0, 0.0, 0.0, 0.0, 281536.0, 811.8976774864443, 87980.0, 0.0, 0.0, 0.0, 64.0, 0.0, 0.0]
    
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    preprocessor = SDNPreprocessor(metadata_dir=os.path.join(base_dir, "preprocessor"))
    preprocessor.load()
    
    iso_forest = joblib.load(os.path.join(base_dir, "models", "isolation_forest.pkl"))
    score_scaler = joblib.load(os.path.join(base_dir, "models", "iso_score_scaler.pkl"))
    
    with open(os.path.join(base_dir, "models_v2", "xgboost_model_v2.pkl"), 'rb') as f:
        xgb_clf = pickle.load(f)
    
    feature_names = preprocessor.feature_list
    flow_dict = dict(zip(feature_names, features))
    
    df = pd.DataFrame([flow_dict])
    X = preprocessor.transform(df)
    
    print("\n## Scaled Feature Vector (After SDNPreprocessor)")
    scaled_dict = dict(zip(feature_names, X[0].tolist()))
    print(json.dumps(scaled_dict, indent=2))
    
    raw_score = -iso_forest.score_samples(X)
    norm_score = score_scaler.transform(raw_score.reshape(-1, 1))[0][0]
    
    print("\n## Isolation Forest Output")
    print(f"Raw Negative Score: {raw_score[0]}")
    print(f"Normalized Score: {norm_score}")
    
    X_aug = np.hstack([X, np.array([[norm_score]])])
    prob = xgb_clf.predict_proba(X_aug)[0]
    
    print("\n## XGBoost Prediction Probabilities")
    print(f"Class 0 (BENIGN): {prob[0]:.4f}")
    print(f"Class 1 (ATTACK): {prob[1]:.4f}")

if __name__ == "__main__":
    main()

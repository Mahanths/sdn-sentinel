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
    X = preprocessor.transform(df)
    
    # Python Path: IF=0.6865
    X_aug_python = np.hstack([X, np.array([[0.6865732670539915]])])
    feature_names_aug = feature_names + ["Anomaly_Score"]
    
    dmat_python = xgb.DMatrix(X_aug_python, feature_names=feature_names_aug)
    contribs_python = xgb_model.get_booster().predict(dmat_python, pred_contribs=True)[0]
    
    # contribs array length is n_features + 1 (the last element is the base margin / expected value)
    base_value_python = contribs_python[-1]
    shap_values_python = contribs_python[:-1]
    
    print("## SHAP Values (Python Execution Path)")
    print(f"Base Value (Expected Log Odds): {base_value_python}")
    
    contributions = list(zip(feature_names_aug, shap_values_python, X_aug_python[0]))
    contributions.sort(key=lambda x: abs(x[1]), reverse=True)
    
    print("\nTop 15 Feature Contributions (Log Odds):")
    total_shap = 0.0
    for name, shap_val, feature_val in contributions[:15]:
        total_shap += shap_val
        print(f"  {name}: {shap_val:+.4f} (Feature Value: {feature_val:.4f})")
    
    # Calculate final probability
    log_odds = base_value_python + np.sum(shap_values_python)
    prob = 1 / (1 + np.exp(-log_odds))
    print(f"\nSum of SHAP Values: {np.sum(shap_values_python):+.4f}")
    print(f"Final Log Odds: {log_odds:+.4f}")
    print(f"Final Probability (Class 1 - ATTACK): {prob:.4f}")
    print(f"Final Probability (Class 0 - BENIGN): {1 - prob:.4f}")
    
    print("\n===============================\n")
    
    # Java Path: Features were only scaled with StandardScaler.
    with open("/home/mahanth-s/sdnproject/common-ml-core/src/main/resources/models/scaler_v2.json") as f:
        scaler_v2 = json.load(f)
    means = np.array(scaler_v2["mean"])
    scales = np.array(scaler_v2["scale"])
    X_java = (np.array(features) - means) / scales
    
    # Java IF=0.0207
    X_aug_java = np.hstack([X_java.reshape(1, -1), np.array([[0.020701022117125434]])])
    dmat_java = xgb.DMatrix(X_aug_java, feature_names=feature_names_aug)
    contribs_java = xgb_model.get_booster().predict(dmat_java, pred_contribs=True)[0]
    
    base_value_java = contribs_java[-1]
    shap_values_java = contribs_java[:-1]
    
    print("## SHAP Values (Java Execution Path)")
    print(f"Base Value (Expected Log Odds): {base_value_java}")
    
    contributions_java = list(zip(feature_names_aug, shap_values_java, X_aug_java[0]))
    contributions_java.sort(key=lambda x: abs(x[1]), reverse=True)
    
    print("\nTop 15 Feature Contributions (Log Odds):")
    total_shap_java = 0.0
    for name, shap_val, feature_val in contributions_java[:15]:
        total_shap_java += shap_val
        print(f"  {name}: {shap_val:+.4f} (Feature Value: {feature_val:.4f})")
        
    log_odds_java = base_value_java + np.sum(shap_values_java)
    prob_java = 1 / (1 + np.exp(-log_odds_java))
    print(f"\nSum of SHAP Values: {np.sum(shap_values_java):+.4f}")
    print(f"Final Log Odds: {log_odds_java:+.4f}")
    print(f"Final Probability (Class 1 - ATTACK): {prob_java:.4f}")
    print(f"Final Probability (Class 0 - BENIGN): {1 - prob_java:.4f}")

if __name__ == "__main__":
    main()

import os
import json
import pickle
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn2pmml import sklearn2pmml
from sklearn2pmml.pipeline import PMMLPipeline
import xml.etree.ElementTree as ET

MODEL_DIR = "/home/mahanth-s/sdnproject/data/models"
EXPORT_DIR = "/home/mahanth-s/sdnproject/onos-security-app/src/main/resources/models"
FEATURE_LIST_PATH = os.path.join(MODEL_DIR, "feature_list_v3.json")

def validate_pmml(pmml_path, expected_features, is_xgb=False):
    tree = ET.parse(pmml_path)
    root = tree.getroot()
    ns = {'pmml': root.tag.split('}')[0].strip('{')}
    
    data_dict = root.find('pmml:DataDictionary', ns)
    if data_dict is None:
        raise ValueError(f"No DataDictionary found in {pmml_path}")
        
    actual_features = []
    outputs = []
    
    for field in data_dict.findall('pmml:DataField', ns):
        name = field.get('name')
        if name in ['Label', 'Prediction', 'decisionFunction', 'outlier', 'probability(0)', 'probability(1)', 'probability(2)']:
            outputs.append(name)
        elif name.startswith('probability('):
            outputs.append(name)
        else:
            actual_features.append(name)
            
    # Check for duplicates
    if len(actual_features) != len(set(actual_features)):
        raise ValueError(f"Duplicate fields detected in {pmml_path}: {actual_features}")
        
    # Check that all exported features are in our expected list
    unexpected = [f for f in actual_features if f not in expected_features]
    if unexpected:
        raise ValueError(f"Unexpected features found in {pmml_path}: {unexpected}")
            
    if is_xgb and 'anomalyScore' not in actual_features:
         raise ValueError(f"'anomalyScore' is missing from XGBoost PMML inputs!")
         
    return len(actual_features), len(outputs), "VERIFIED", "VERIFIED" if is_xgb else "N/A"

def export_models():
    print("Loading feature list...")
    with open(FEATURE_LIST_PATH, "r") as f:
        feature_names = json.load(f)
        
    print("Loading Stage 9 (v3) pickle models...")
    with open(os.path.join(MODEL_DIR, "IsolationForest_v3.pkl"), "rb") as f:
        iforest = pickle.load(f)
    with open(os.path.join(MODEL_DIR, "XGBoost_v3.pkl"), "rb") as f:
        xgb_model = pickle.load(f)

    # Force feature names into the fitted estimators
    iforest.feature_names_in_ = np.array(feature_names)
    
    xgb_features = feature_names + ["anomalyScore"]
    if hasattr(xgb_model, "get_booster"):
        xgb_model.get_booster().feature_names = xgb_features

    # 1. Export Isolation Forest
    iforest_pipeline = PMMLPipeline([("isolation_forest", iforest)])
    iforest_pmml = os.path.join(EXPORT_DIR, "isolation_forest_v3.pmml")
    sklearn2pmml(iforest_pipeline, iforest_pmml, with_repr=True)
    if_in, if_out, if_feat, _ = validate_pmml(iforest_pmml, feature_names, is_xgb=False)
    
    # 2. Export XGBoost
    xgb_pipeline = PMMLPipeline([("classifier", xgb_model)])
    xgb_pmml = os.path.join(EXPORT_DIR, "xgboost_v3.pmml")
    sklearn2pmml(xgb_pipeline, xgb_pmml, with_repr=True)
    xgb_in, xgb_out, xgb_feat, xgb_score = validate_pmml(xgb_pmml, xgb_features, is_xgb=True)
    
    print("\nIsolation Forest PMML")
    print("---------------------")
    print(f"Input Fields : {if_in}")
    print(f"Output Fields: {if_out}")
    print(f"Feature Names: {if_feat}")
    
    print("\nXGBoost PMML")
    print("------------")
    print(f"Input Fields : {xgb_in}")
    print(f"Output Fields: {xgb_out}")
    print(f"Feature Names: {xgb_feat}")
    print(f"Anomaly Score: {xgb_score}")
    
    print("\nExport Status: SUCCESS\n")

if __name__ == "__main__":
    os.makedirs(EXPORT_DIR, exist_ok=True)
    export_models()

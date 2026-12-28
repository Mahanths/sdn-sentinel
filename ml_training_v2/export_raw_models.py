import joblib
import pickle
from sklearn2pmml.pipeline import PMMLPipeline
from sklearn2pmml import sklearn2pmml
import os
import json

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
iso = joblib.load(os.path.join(base_dir, "models", "isolation_forest.pkl"))
with open(os.path.join(base_dir, "models_v2", "xgboost_model_v2.pkl"), 'rb') as f:
    xgb_clf = pickle.load(f)

with open(os.path.join(base_dir, "preprocessor", "preprocessing_metadata.json"), 'r') as f:
    feature_names = json.load(f)["feature_order"]

xgb_pipeline = PMMLPipeline([("classifier", xgb_clf)])
xgb_pipeline.active_fields = feature_names + ["Anomaly_Score"]
sklearn2pmml(xgb_pipeline, os.path.join(base_dir, "models", "xgboost_raw.pmml"), with_repr=True)

import pickle
import json
import xgboost as xgb
from sklearn2pmml import sklearn2pmml
from sklearn2pmml.pipeline import PMMLPipeline
import os

MODEL_DIR = "/home/mahanth-s/sdnproject/ml_training_v2/models_v2"
EXPORT_DIR = "/home/mahanth-s/sdnproject/ml_training_v2/export"

if not os.path.exists(EXPORT_DIR):
    os.makedirs(EXPORT_DIR)

print("Loading original pickle models...")
with open(os.path.join(MODEL_DIR, "scaler_v2.pkl"), "rb") as f:
    scaler = pickle.load(f)

with open(os.path.join(MODEL_DIR, "isolation_forest_v2.pkl"), "rb") as f:
    iforest = pickle.load(f)

with open(os.path.join(MODEL_DIR, "xgboost_model_v2.pkl"), "rb") as f:
    xgb_model = pickle.load(f)

print("Exporting XGBoost to binary...")
xgb_bin_path = os.path.join(EXPORT_DIR, "xgboost_v2.bin")
xgb_model.save_model(xgb_bin_path)
print(f"✅ XGBoost exported to {xgb_bin_path}")

print("Exporting Scaler and Isolation Forest to PMML...")
pipeline = PMMLPipeline([
    ("scaler", scaler),
    ("isolation_forest", iforest)
])

pmml_path = os.path.join(EXPORT_DIR, "anomaly_pipeline_v2.pmml")
try:
    sklearn2pmml(pipeline, pmml_path, with_repr=True)
    print(f"✅ Pipeline exported to {pmml_path}")
except Exception as e:
    print(f"❌ Failed to export to PMML: {e}")
    print("Make sure you have 'sklearn2pmml' installed: pip install sklearn2pmml")

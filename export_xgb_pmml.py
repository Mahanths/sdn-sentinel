import pickle
import xgboost as xgb
from sklearn2pmml import sklearn2pmml
from sklearn2pmml.pipeline import PMMLPipeline
import os

MODEL_DIR = "/home/mahanth-s/sdnproject/ml_training_v2/models_v2"
EXPORT_DIR = "/home/mahanth-s/sdnproject/ml_training_v2/export"

print("Loading XGBoost pickle model...")
with open(os.path.join(MODEL_DIR, "xgboost_model_v2.pkl"), "rb") as f:
    xgb_model = pickle.load(f)

print("Exporting XGBoost to PMML...")
# Wrap it in a PMMLPipeline
pipeline = PMMLPipeline([
    ("classifier", xgb_model)
])

pmml_path = os.path.join(EXPORT_DIR, "xgboost_v2.pmml")
try:
    sklearn2pmml(pipeline, pmml_path, with_repr=True)
    print(f"✅ XGBoost exported to PMML: {pmml_path}")
except Exception as e:
    print(f"❌ Failed to export XGBoost to PMML: {e}")

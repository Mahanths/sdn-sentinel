import pickle
from sklearn2pmml.pipeline import PMMLPipeline
from sklearn2pmml import sklearn2pmml
import os
from pathlib import Path

output_dir = Path('export')
if not output_dir.exists():
    output_dir = Path('models_v2')

print(f"Loading from {output_dir}")

with open(output_dir / 'scaler_v2.pkl', 'rb') as f:
    scaler = pickle.load(f)
with open(output_dir / 'xgboost_model_v2.pkl', 'rb') as f:
    xgb = pickle.load(f)
with open(output_dir / 'isolation_forest_v2.pkl', 'rb') as f:
    iso = pickle.load(f)

print("Exporting XGBoost with scaler...")
xgb_pipeline = PMMLPipeline([("scaler", scaler), ("classifier", xgb)])
sklearn2pmml(xgb_pipeline, str(output_dir / 'xgboost_v3.pmml'), with_repr=True)

print("Exporting Isolation Forest with scaler...")
iso_pipeline = PMMLPipeline([("scaler", scaler), ("classifier", iso)])
sklearn2pmml(iso_pipeline, str(output_dir / 'isolation_forest_v3.pmml'), with_repr=True)

print("Done exporting!")

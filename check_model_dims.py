import joblib
import json
from pathlib import Path

models_dir = Path("models_v2")
scaler = joblib.load(models_dir / "scaler_v2.pkl")
iso_forest = joblib.load(models_dir / "isolation_forest_v2.pkl")
xgb = joblib.load(models_dir / "xgboost_model_v2.pkl")

with open(models_dir / "feature_list_v2.json", "r") as f:
    feature_list = json.load(f)

print(f"Feature List Length: {len(feature_list)}")
print(f"Scaler n_features_in_: {scaler.n_features_in_}")
print(f"IsoForest n_features_in_: {iso_forest.n_features_in_}")
print(f"XGBoost n_features_in_: {xgb.n_features_in_}")
print(f"XGBoost feature_names_in_: {getattr(xgb, 'feature_names_in_', 'N/A')}")

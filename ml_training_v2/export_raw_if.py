import joblib
import os
import json

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
score_scaler = joblib.load(os.path.join(base_dir, "models", "iso_score_scaler.pkl"))

export = {
    "min": score_scaler.min_.tolist(),
    "scale": score_scaler.scale_.tolist()
}
with open(os.path.join(base_dir, "models", "iso_score_scaler.json"), 'w') as f:
    json.dump(export, f)
print("Exported score scaler!")

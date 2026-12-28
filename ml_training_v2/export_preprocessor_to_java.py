import os
import json
import numpy as np
import joblib

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
meta_dir = os.path.join(base_dir, "preprocessor")

with open(os.path.join(meta_dir, "preprocessing_metadata.json"), 'r') as f:
    metadata = json.load(f)

robust = joblib.load(os.path.join(meta_dir, "robust_scaler.pkl"))
standard = joblib.load(os.path.join(meta_dir, "standard_scaler.pkl"))

feature_list = metadata["feature_order"]
scaling_map = metadata["scaling_map"]

robust_cols = [c for c in feature_list if "RobustScaler" in scaling_map.get(c, "")]
std_cols = [c for c in feature_list if "StandardScaler" in scaling_map.get(c, "")]

robust_dict = {}
for i, col in enumerate(robust_cols):
    robust_dict[col] = {
        "center": robust.center_[i],
        "scale": robust.scale_[i]
    }
    
std_dict = {}
for i, col in enumerate(std_cols):
    std_dict[col] = {
        "mean": standard.mean_[i],
        "scale": standard.scale_[i]
    }

export = {
    "feature_list": feature_list,
    "scaling_map": scaling_map,
    "feature_medians": metadata["feature_medians"],
    "robust_scaler": robust_dict,
    "standard_scaler": std_dict
}

out_path = os.path.join(base_dir, "preprocessor", "java_preprocessor_config.json")
with open(out_path, 'w') as f:
    json.dump(export, f, indent=4)
print(f"Exported to {out_path}")

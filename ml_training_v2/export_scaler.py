import pickle
import json
import os
from pathlib import Path

output_dir = Path('export')
if not output_dir.exists():
    output_dir = Path('models_v2')

with open(output_dir / 'scaler_v2.pkl', 'rb') as f:
    scaler = pickle.load(f)

scaler_params = {
    "mean": scaler.mean_.tolist(),
    "scale": scaler.scale_.tolist()
}

with open(output_dir / 'scaler_v2.json', 'w') as f:
    json.dump(scaler_params, f, indent=4)

print(f"Saved scaler to {output_dir / 'scaler_v2.json'}")

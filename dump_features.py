import pandas as pd
import json

def hook(features, flow_id, label):
    with open(f"{label}_features.json", "w") as f:
        json.dump({flow_id: features}, f, indent=2)

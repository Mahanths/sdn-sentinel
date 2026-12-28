import pandas as pd
import json
import logging
from brain.inference_engine import SentinelInferenceEngine
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Mock the DatasetExporter so it doesn't crash
class MockExporter:
    def export(self, **kwargs):
        pass

import brain.inference_engine
brain.inference_engine.exporter = MockExporter()

engine = SentinelInferenceEngine()
engine.load_models()

df_benign = pd.read_csv("runtime_dataset/csv/benign_session.csv", nrows=1)
df_attack = pd.read_csv("runtime_dataset/csv/attack_session.csv", nrows=1)

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)
    prep_features = prep_meta["feature_order"]

def test_sample(df_sample, label):
    print(f"\n--- Testing {label} Sample ---")
    row = df_sample.iloc[0]
    
    feature_dict = {}
    for i, feat_name in enumerate(prep_features):
        feature_dict[feat_name] = row[f"Feature{i+1:02d}"]
    
    print(f"Constructed feature_dict with {len(feature_dict)} features")
    
    result = engine.predict_vector(
        feature_dict=feature_dict,
        flow_id=row["FlowID"],
        src_ip=row["SrcIP"],
        dst_ip=row["DstIP"],
        src_port=row["SrcPort"],
        dst_port=row["DstPort"],
        protocol=row["Protocol"]
    )
    
    print(f"Result: {result}")
    return result

test_sample(df_benign, "BENIGN")
test_sample(df_attack, "ATTACK")


import pandas as pd
import json
import logging
import os
import numpy as np

# Suppress logger for inference to avoid flooding logs
logging.getLogger("brain.inference_engine").setLevel(logging.ERROR)

from brain.inference_engine import SentinelInferenceEngine

# Mock exporter
class MockExporter:
    def export(self, **kwargs): pass

import brain.inference_engine
brain.inference_engine.exporter = MockExporter()

engine = SentinelInferenceEngine()
engine.load_models()

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)
    prep_features = prep_meta["feature_order"]

def evaluate_dataset(filepath, name, is_master=False):
    print(f"\n{'='*50}\nEvaluating {name}: {filepath}\n{'='*50}")
    
    total = 0
    success = 0
    failed = 0
    normal = 0
    attack = 0
    anomalies = []
    confidences = []
    
    # Process in chunks
    chunksize = 10000
    for chunk in pd.read_csv(filepath, chunksize=chunksize, low_memory=False):
        for index, row in chunk.iterrows():
            total += 1
            if total % 20000 == 0:
                print(f"Processed {total} rows...")
                
            feature_dict = {}
            try:
                # If master benign, the features are named normally.
                if is_master:
                    # Master benign has CICIDS columns like "Flow Duration", "Tot Fwd Pkts", etc.
                    # Wait, master_benign_clean.csv might already be mapped to model features.
                    # The script build_master_benign.py mapped it.
                    # We'll just pass the dict directly
                    # However, predict_vector expects keys to match prep_features!
                    # Actually, if we use engine.predict_vector, it expects prep_features.
                    # Since we are evaluating the historic runtime CSVs, let's just stick to them first.
                    pass
                else:
                    for i, feat_name in enumerate(prep_features):
                        feature_dict[feat_name] = row[f"Feature{i+1:02d}"]
                
                result = engine.predict_vector(
                    feature_dict=feature_dict,
                    flow_id=row.get("FlowID", "unknown")
                )
                
                if "error" in result:
                    failed += 1
                else:
                    success += 1
                    if result["prediction"] == "Normal":
                        normal += 1
                    else:
                        attack += 1
                        
                    anomalies.append(result["anomaly_score"])
                    confidences.append(result["confidence"])
                    
            except Exception as e:
                failed += 1
                
        if is_master and total >= 100000:
            print("Stopping master evaluation early (evaluated 100k rows).")
            break

    print(f"--- Results for {name} ---")
    print(f"Total Rows : {total}")
    print(f"Success    : {success}")
    print(f"Failed     : {failed}")
    print(f"Normal     : {normal}")
    print(f"Attack     : {attack}")
    if anomalies:
        print(f"Anomaly Score - Mean: {np.mean(anomalies):.4f}, Std: {np.std(anomalies):.4f}, Min: {np.min(anomalies):.4f}, Max: {np.max(anomalies):.4f}")
        print(f"Confidence    - Mean: {np.mean(confidences):.4f}, Std: {np.std(confidences):.4f}")

evaluate_dataset("runtime_dataset/csv/benign_session.csv", "Historical Benign")
evaluate_dataset("runtime_dataset/csv/attack_session.csv", "Historical Attack")


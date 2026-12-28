import sys
import numpy as np
import pandas as pd

sys.path.append('.')
from brain.inference_engine import SentinelInferenceEngine

engine = SentinelInferenceEngine(base_dir="ml_training_v2")
engine.load_models()

attack_df = pd.read_csv("runtime_dataset/current_pipeline/FINAL_attack_session.csv", low_memory=False)
feature_cols = [f'Feature{i+1:02d}' for i in range(40)]
feat_df = attack_df[feature_cols].apply(pd.to_numeric, errors='coerce')
feat_df.columns = engine.preprocessor.feature_list

print("Evaluating 61 attack records directly through Python XGBoost predict_vector...")
print("="*80)

results = []
for idx, row in feat_df.iterrows():
    flow_dict = row.to_dict()
    # Call the exact method used by the api_server
    pred = engine.predict_vector(
        feature_dict=flow_dict,
        flow_id=f"flow-{idx}",
        src_ip="10.10.10.1",
        dst_ip="10.10.10.103",
        src_port=12345,
        dst_port=80,
        protocol=6
    )
    
    res = {
        "record": idx,
        "anomaly_score": pred.get('anomaly_score', 0),
        "outlier": pred.get('outlier', False),
        "predicted_class": pred.get('predicted_class', 0),
        "prediction": pred.get('prediction', 'Normal'),
        "confidence": pred.get('confidence', 0)
    }
    results.append(res)

df_res = pd.DataFrame(results)

print("SUMMARY METRICS")
print(f"Total Records: {len(df_res)}")
TP = int(df_res['predicted_class'].sum())
print(f"Predicted Attack (TP): {TP}")
FN = len(df_res) - TP
print(f"Predicted Normal (FN): {FN}")
print(f"Average Confidence: {df_res['confidence'].mean():.4f}")
print(f"Maximum Confidence: {df_res['confidence'].max():.4f}")
print(f"Minimum Confidence: {df_res['confidence'].min():.4f}")
print(f"Average Anomaly Score: {df_res['anomaly_score'].mean():.4f}")

print("\nSince all 61 records are attacks:")
print(f"Recall: {TP / (TP + FN):.4f}")
print(f"False Negative Rate (FNR): {FN / (TP + FN):.4f}")


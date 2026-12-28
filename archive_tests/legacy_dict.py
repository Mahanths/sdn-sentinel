import sys
sys.path.append('.')
from brain.inference_engine import SentinelInferenceEngine

engine = SentinelInferenceEngine(base_dir="ml_training_v2")
engine.load_models()

preprocessor_features = engine.preprocessor.feature_list

print("Total expected features:", len(preprocessor_features))
print("Expected features:", preprocessor_features)

exact_flow_dict = {feat: float(i) for i, feat in enumerate(preprocessor_features)}
print("\nKeys in exact_flow_dict:", list(exact_flow_dict.keys()))

res = engine.predict_flow(exact_flow_dict)
print("\nResult:", res)

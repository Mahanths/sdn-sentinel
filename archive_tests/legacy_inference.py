import json
from brain.inference_engine import SentinelInferenceEngine

engine = SentinelInferenceEngine()
engine.load_models()

features = {
    "Tot Fwd Pkts": 10,
    "Tot Bwd Pkts": 10,
    "TotLen Fwd Pkts": 500,
    "TotLen Bwd Pkts": 500
}
for i in range(36):
    features[f"Dummy_Feature_{i}"] = 1.0

flow_features = list(features.values())
if len(flow_features) < 40:
    flow_features.extend([0.0] * (40 - len(flow_features)))

print("Testing predict_vector directly:")
res = engine.predict_vector(flow_features, "synth")
print(json.dumps(res, indent=2))

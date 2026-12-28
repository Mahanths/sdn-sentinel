import pickle
import json
import xgboost as xgb
import pandas as pd
import numpy as np
import os

MODEL_DIR = "/home/mahanth-s/sdnproject/ml_training_v2/models_v2"

print("Loading original pickle models for parity test...")
with open(os.path.join(MODEL_DIR, "scaler_v2.pkl"), "rb") as f:
    scaler = pickle.load(f)

with open(os.path.join(MODEL_DIR, "isolation_forest_v2.pkl"), "rb") as f:
    iforest = pickle.load(f)

with open(os.path.join(MODEL_DIR, "xgboost_model_v2.pkl"), "rb") as f:
    xgb_model = pickle.load(f)

# Create 3 dummy test samples (40 features each)
# Sample 1: Zeros
# Sample 2: Ones
# Sample 3: Halves
samples = [
    np.zeros(40),
    np.ones(40),
    np.full(40, 0.5)
]

print("\n--- PYTHON INFERENCE RESULTS ---")
results = []
for i, raw_features in enumerate(samples):
    # 1. Scale
    scaled = scaler.transform([raw_features])
    
    # 2. Isolation Forest Score
    iso_score_samples = iforest.score_samples(scaled)[0]
    iso_score_neg = -iso_score_samples
    iso_decision = iforest.decision_function(scaled)[0]
    
    # 3. XGBoost
    # The training script used -score_samples
    xgb_input = np.append(scaled[0], iso_score_neg)
    probs = xgb_model.predict_proba([xgb_input])[0]
    
    predicted_class = np.argmax(probs)
    confidence = probs[predicted_class]
    
    print(f"Sample {i}:")
    print(f"  Raw [0..4]: {raw_features[:5]}")
    print(f"  score_samples:     {iso_score_samples:.6f}")
    print(f"  -score_samples:    {iso_score_neg:.6f}")
    print(f"  decision_function: {iso_decision:.6f}")
    print(f"  Predicted Class: {predicted_class}")
    print(f"  Confidence:      {confidence:.6f}\n")
    
    results.append({
        "sample": i,
        "raw_features": raw_features.tolist(),
        "score_samples": float(iso_score_samples),
        "decision_function": float(iso_decision),
        "predicted_class": int(predicted_class),
        "confidence": float(confidence)
    })

# Save to JSON for Java to read
with open("/home/mahanth-s/sdnproject/parity_test_data.json", "w") as f:
    json.dump(results, f, indent=2)
print("Saved parity test data to /home/mahanth-s/sdnproject/parity_test_data.json")

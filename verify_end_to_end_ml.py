#!/usr/bin/env python3
import sys
import time
import requests
import sqlite3
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from brain.inference_engine import SentinelInferenceEngine

print("Starting End-to-End ML Pipeline Verification...")

try:
    engine = SentinelInferenceEngine()
    engine.load_models()
    if not engine.is_loaded:
        print("FAILED: Models did not load.")
        sys.exit(1)
    print("SUCCESS: Models loaded.")
except Exception as e:
    print(f"FAILED: Error initializing InferenceEngine: {e}")
    sys.exit(1)

features = [1.0] * 40
print(f"Testing predict_vector with {len(features)} features...")

try:
    result = engine.predict_vector(features, flow_id="test_flow_123")
    print("Inference Result:", result)

    if "error" in result:
        print("FAILED: Inference error:", result["error"])
        sys.exit(1)

    print(f"SUCCESS: Pipeline produced prediction: {result.get('prediction')} (Confidence: {result.get('confidence')})")
except Exception as e:
    print(f"FAILED: Error during prediction: {e}")
    sys.exit(1)

print("\n--- End-to-End ML Pipeline Verification Passed! ---")
sys.exit(0)

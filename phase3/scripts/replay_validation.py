import json
import sys
import os
import logging

logging.basicConfig(level=logging.INFO)
sys.path.append(os.path.abspath("."))
from brain.volumetric_detector import detector_instance

jsonl_file = "phase3/results/volumetric_observations.jsonl"

print("==================================================")
print("PHASE 3B REPLAY VALIDATION")
print("==================================================")
print("NOTE: Replay validation verifies implementation behavior only.")
print("It does NOT validate production security thresholds, as the")
print("observed rates are heavily undersampled during queue saturation.")
print("==================================================")

try:
    with open(jsonl_file, "r") as f:
        for line in f:
            if line.strip():
                payload = json.loads(line.strip())
                detector_instance.ingest(payload, record_to_file=False)
except FileNotFoundError:
    print("Observation file not found!")
except Exception as e:
    print(f"Error during replay: {e}")

print("Replay complete.")

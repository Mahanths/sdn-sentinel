import sys
sys.path.append("/home/mahanth-s/sdnproject")
from brain.inference_engine import SentinelInferenceEngine
import json

engine = SentinelInferenceEngine()
engine.load_models()
print(engine.preprocessor.feature_list)

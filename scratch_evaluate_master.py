import pandas as pd
import json
import numpy as np
from time import time

from brain.inference_engine import SentinelInferenceEngine

engine = SentinelInferenceEngine()
engine.load_models()

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)
    prep_features = prep_meta["feature_order"]

def evaluate_master(filepath):
    print(f"\n{'='*50}\nEvaluating Master: {filepath}\n{'='*50}")
    start = time()
    
    # Read entire CSV - limit to 100k rows
    df = pd.read_csv(filepath, low_memory=False, nrows=100000)
    
    # The master dataset uses CICIDS column names directly!
    # BUT wait, the preprocessing metadata uses "Fwd Packet Length Mean" etc.
    # Let's see if the columns in df match prep_features.
    
    # Let's map CICIDS to prep_features using the mapping we found
    mapping = {
        "Flow Duration": "Flow Duration", # but wait, it uses Fwd Packet Length Mean? No, my mapping script mapped them wrong!
    }
    
    # Actually, build_master_benign.py probably didn't use dataset_exporter.
    # Let's just print the columns of master_benign_clean.csv
    print("Master columns:", list(df.columns))

evaluate_master("data/dataset_v3/master_benign_clean.csv")


import warnings
warnings.filterwarnings('ignore')
import pandas as pd
import numpy as np
import joblib
import pickle
from pathlib import Path
from sklearn.metrics import accuracy_score, classification_report
import sys

# Add project root to path
sys.path.append('/home/mahanth-s/sdnproject')
from v2_pipeline.inference_v2 import V2InferenceEngine

def verify():
    print("Loading V2 Inference Engine...")
    engine = V2InferenceEngine(models_dir="/home/mahanth-s/sdnproject/brain/models_v2")
    
    print("Loading a test dataset (CICIDS2018)...")
    df = pd.read_csv("/home/mahanth-s/sdnproject/MachineLearningCSV/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv", nrows=10000, on_bad_lines='skip')
    
    print("Extracting features...")
    # Basic mapping
    aliases = {
        'Total Fwd Packets': 'Tot Fwd Pkts', 'Total Backward Packets': 'Tot Bwd Pkts',
        'Total Length of Fwd Packets': 'TotLen Fwd Pkts', 'Total Length of Bwd Packets': 'TotLen Bwd Pkts',
        'Fwd Packet Length Max': 'Fwd Pkt Len Max', 'Fwd Packet Length Min': 'Fwd Pkt Len Min',
        'Fwd Packet Length Mean': 'Fwd Pkt Len Mean', 'Fwd Packet Length Std': 'Fwd Pkt Len Std',
        'Bwd Packet Length Max': 'Bwd Pkt Len Max', 'Bwd Packet Length Min': 'Bwd Pkt Len Min',
        'Bwd Packet Length Mean': 'Bwd Pkt Len Mean', 'Bwd Packet Length Std': 'Bwd Pkt Len Std',
        'Fwd IAT Total': 'Fwd IAT Tot', 'Bwd IAT Total': 'Bwd IAT Tot',
        'Flow Bytes/s': 'Flow Byts/s', 'Flow Packets/s': 'Flow Pkts/s',
        'Fwd Packets/s': 'Fwd Pkts/s', 'Bwd Packets/s': 'Bwd Pkts/s',
        'Min Packet Length': 'Pkt Len Min', 'Max Packet Length': 'Pkt Len Max',
        'Packet Length Mean': 'Pkt Len Mean', 'Packet Length Std': 'Pkt Len Std',
        'Fwd Header Length': 'Fwd Header Len', 'Bwd Header Length': 'Bwd Header Len'
    }
    df.columns = [str(col).strip() for col in df.columns]
    df = df.rename(columns=aliases)
    
    features_only = df[[c for c in engine.feature_list if c in df.columns]]
    features_only = features_only.replace([np.inf, -np.inf], np.nan).fillna(0)
    
    y_true = []
    for l in df['Label'].astype(str):
        l_lower = l.strip().lower()
        if l_lower == 'benign': y_true.append('Benign')
        elif 'dos' in l_lower: y_true.append('DoS/DDoS')
        elif 'portscan' in l_lower: y_true.append('Probe')
        elif 'web' in l_lower: y_true.append('Web Attack')
        else: y_true.append('Other')
    
    print("Running predictions...")
    correct = 0
    total = len(features_only)
    for i in range(total):
        row_dict = features_only.iloc[i].to_dict()
        pred = engine.predict(row_dict)
        # Check against mapped Label
        is_attack_true = (y_true[i] != 'Benign')
        if pred['is_attack'] == is_attack_true:
            correct += 1
            
    acc = (correct / total) * 100
    print("\n" + "="*50)
    print(f"VERIFICATION COMPLETE")
    print(f"Samples Tested: {total}")
    print(f"Correct Predictions: {correct}")
    print(f"ACCURACY: {acc:.2f}%")
    print("="*50)

if __name__ == "__main__":
    verify()

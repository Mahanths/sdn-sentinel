#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import pickle

BENIGN_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Benign_v3.parquet"
ATTACK_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Attack_v3.parquet"
OUTPUT_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Combined_Scored_v3.parquet"
IF_MODEL_PATH = "/home/mahanth-s/sdnproject/data/models/IsolationForest_v3.pkl"

def main():
    print("Starting IF Score Generation...")
    
    if not os.path.exists(IF_MODEL_PATH):
        print(f"Error: Isolation Forest model not found at {IF_MODEL_PATH}")
        return
        
    print("Loading Isolation Forest model...")
    with open(IF_MODEL_PATH, 'rb') as f:
        model = pickle.load(f)
        
    dfs = []
    
    if os.path.exists(BENIGN_DATASET):
        print("Scoring Benign Dataset...")
        df_b = pd.read_parquet(BENIGN_DATASET)
        X_b = df_b.drop(columns=['Label'], errors='ignore').values
        scores_b = model.decision_function(X_b)
        df_b['IF_Anomaly_Score'] = scores_b
        # Ensure Label is present and correct
        if 'Label' not in df_b.columns:
            df_b['Label'] = 'BENIGN'
        dfs.append(df_b)
        
    if os.path.exists(ATTACK_DATASET):
        print("Scoring Attack Dataset...")
        df_a = pd.read_parquet(ATTACK_DATASET)
        X_a = df_a.drop(columns=['Label'], errors='ignore').values
        scores_a = model.decision_function(X_a)
        df_a['IF_Anomaly_Score'] = scores_a
        dfs.append(df_a)
        
    if not dfs:
        print("Error: No datasets found to score.")
        return
        
    print("Combining datasets...")
    df_combined = pd.concat(dfs, ignore_index=True)
    
    # Verify we have exactly 42 columns (40 features + Label + IF_Anomaly_Score)
    if len(df_combined.columns) != 42:
        print(f"Warning: Expected 42 columns, got {len(df_combined.columns)}")
        
    # Reorder columns so Label is last, IF_Anomaly_Score is second to last
    cols = [c for c in df_combined.columns if c not in ['Label', 'IF_Anomaly_Score']]
    cols.append('IF_Anomaly_Score')
    cols.append('Label')
    
    df_combined = df_combined[cols]
    
    print(f"Saving Scored Dataset with {len(df_combined):,} rows to {OUTPUT_DATASET}...")
    df_combined.to_parquet(OUTPUT_DATASET, index=False)
    print("Done!")

if __name__ == "__main__":
    main()

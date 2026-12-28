import sys
import os
import json
import numpy as np
import pandas as pd
from scipy.spatial.distance import cosine, mahalanobis

def main():
    # Mininet attack raw features (already mapped to v3 schema)
    raw_features = [4.8911E7, 4399.0, 0.0, 281536.0, 0.0, 64.0, 64.0, 64.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5756.087587659217, 89.93886855717527, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 4.8911E7, 11121.191450659388, 811.8976774864443, 22000.0, 4000.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 87980.0, 0.0, 89.93886855717527, 0.0, 64.0, 64.0, 64.0]
    X_mini = np.array(raw_features, dtype=np.float64)
    
    with open("/home/mahanth-s/sdnproject/data/models/feature_list_v3.json", "r") as f:
        feature_names = json.load(f)
        if isinstance(feature_names, dict):
            feature_names = feature_names["features"]
    
    print("Loading Hybrid_Combined_Scored_v3.parquet...")
    df = pd.read_parquet("/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Combined_Scored_v3.parquet")
    
    # 250k rows sample to compute covariance matrices
    df_sample = df.sample(n=250000, random_state=42)
    labels = df_sample['Label'].values
    
    # Ensure correct column order
    df_features = df_sample[feature_names]
    X_train = df_features.values.astype(np.float64)
    
    unique_labels = np.unique(labels)
    
    print("\n--- Centroid Distances (Raw Feature Space) ---")
    
    with open("/home/mahanth-s/sdnproject/investigation/phase5_dataset_similarity/similarity_output.md", "w") as out_f:
        out_f.write("# Dataset Similarity Analysis (Phase 5)\n\n")
        
        for label in unique_labels:
            X_class = X_train[labels == label]
            centroid = np.mean(X_class, axis=0)
            
            # Cosine Similarity
            # Add eps to avoid div by zero if centroid is all 0
            if np.linalg.norm(centroid) > 0 and np.linalg.norm(X_mini) > 0:
                cos_sim = 1 - cosine(X_mini, centroid)
            else:
                cos_sim = 0.0
                
            # Mahalanobis Distance
            cov = np.cov(X_class.T) + np.eye(X_class.shape[1]) * 1e-4
            inv_cov = np.linalg.inv(cov)
            
            try:
                mahal = mahalanobis(X_mini, centroid, inv_cov)
            except Exception as e:
                mahal = float('inf')
                
            print(f"Class: {label} | Cosine: {cos_sim:.4f} | Mahalanobis: {mahal:.4f}")
            out_f.write(f"### {label}\n")
            out_f.write(f"- **Cosine Similarity:** {cos_sim:.4f}\n")
            out_f.write(f"- **Mahalanobis Distance:** {mahal:.4f}\n\n")

if __name__ == "__main__":
    main()

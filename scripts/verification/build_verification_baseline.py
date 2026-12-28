import os
import json
import pandas as pd
import glob
import numpy as np

def normalize_column_name(col):
    return str(col).strip()

def get_manual_overrides():
    return {
        "Min Packet Length": "Pkt Len Min",
        "Max Packet Length": "Pkt Len Max",
        "Average Packet Size": "Packet Length Mean",
        "Fwd Header Length.1": "Fwd Header Len",
        "Init_Win_bytes_forward": "Init Fwd Win Byts",
        "Init_Win_bytes_backward": "Init Bwd Win Byts",
        "act_data_pkt_fwd": "Fwd Act Data Pkts",
        "min_seg_size_forward": "Fwd Seg Size Min",
    }

def main():
    print("Building Verification Baseline (v2) from raw datasets...")
    
    # 1. Load the Target Feature List (Source of Truth)
    preprocessor_path = "/home/mahanth-s/sdnproject/common-ml-core/src/main/resources/models/java_preprocessor_config.json"
    with open(preprocessor_path, 'r') as f:
        config = json.load(f)
        target_features = config["feature_list"]
        
    print(f"Target Features: {len(target_features)}")
    
    # 2. Load Mapping Dictionaries
    mapping_path = "/home/mahanth-s/sdnproject/ml_training_v2/reports/phase1_6/feature_mapping.json"
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
    overrides = get_manual_overrides()
    
    # 3. Process Raw Files
    dataset_dir = '/home/mahanth-s/sdnproject_backup_2026-04-23_COMPLETE/sdnproject/zerotrust_framework/MachineLearningCVE'
    csv_files = glob.glob(f"{dataset_dir}/*.csv")
    
    sampled_chunks = []
    total_sampled = 0
    target_samples = 50000
    
    for file_path in csv_files:
        if total_sampled >= target_samples:
            break
            
        print(f"Processing {os.path.basename(file_path)}...")
        try:
            # Only read the first chunk to keep it fast
            for chunk in pd.read_csv(file_path, chunksize=50000, on_bad_lines='skip', encoding='utf-8', engine='python'):
                # Normalize and rename columns
                rename_dict = {}
                for raw_col in chunk.columns:
                    norm_col = normalize_column_name(raw_col)
                    mapped = feature_mapping.get(norm_col, norm_col)
                    mapped = overrides.get(mapped, mapped)
                    rename_dict[raw_col] = mapped
                    
                chunk.rename(columns=rename_dict, inplace=True)
                
                # Deduplicate columns if any
                chunk = chunk.loc[:, ~chunk.columns.duplicated(keep='first')].copy()
                
                # Check for label column
                label_col = next((c for c in chunk.columns if str(c).strip().lower() == 'label'), None)
                if not label_col:
                    continue
                    
                # Filter Benign
                benign_mask = chunk[label_col].astype(str).str.lower().str.strip() == 'benign'
                benign_chunk = chunk[benign_mask].copy()
                
                # Check if all target features exist
                missing = [f for f in target_features if f not in benign_chunk.columns]
                if missing:
                    # The production SDNPreprocessor imputes missing features with 0.0
                    for col in missing:
                        benign_chunk[col] = 0.0
                    
                # Extract the 40 features
                benign_chunk = benign_chunk[target_features]
                
                sampled_chunks.append(benign_chunk)
                total_sampled += len(benign_chunk)
                
                print(f"  Extracted {len(benign_chunk)} benign rows.")
                break # Only one chunk per file
                
        except Exception as e:
            print(f"Error reading {file_path}: {e}")
            
    if not sampled_chunks:
        print("Failed to build baseline dataset.")
        return
        
    master_df = pd.concat(sampled_chunks, ignore_index=True)
    
    # Cleaning
    print(f"\nTotal extracted: {len(master_df)}")
    master_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    master_df.dropna(inplace=True)
    
    # Sample down if exceeded
    if len(master_df) > target_samples:
        master_df = master_df.sample(n=target_samples, random_state=42)
        
    print(f"Final clean baseline size: {len(master_df)}")
    
    # Save
    out_path = '/home/mahanth-s/sdnproject/data/dataset_v3/master_benign_clean_v2.csv'
    master_df.to_csv(out_path, index=False)
    print(f"Saved to {out_path}")

if __name__ == "__main__":
    main()

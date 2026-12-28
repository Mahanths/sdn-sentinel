import os
import glob
import json
import pandas as pd
from sklearn.model_selection import train_test_split

def build_v3_dataset():
    print("Starting Phase 2 & 3: Build Dataset V3 Pipeline")
    
    # 1. Load Contract
    contract_path = 'scripts/dataset_v3/feature_contract.json'
    with open(contract_path, 'r') as f:
        contract = json.load(f)
        
    required_features = [f['name'] for f in contract['features']]
    required_metadata = contract['attack_metadata_requirements']
    
    valid_labels = []
    for family, labels in contract['labels']['attack_taxonomy'].items():
        valid_labels.extend(labels)
        
    # 2. Load Master Benign
    master_benign_path = 'data/dataset_v3/master_benign_clean.csv'
    if not os.path.exists(master_benign_path):
        print(f"Error: {master_benign_path} not found.")
        return
        
    print(f"Loading {master_benign_path}...")
    benign_df = pd.read_csv(master_benign_path, low_memory=False)
    
    # Pad Benign with missing metadata columns (Capture_ID, Attack_Name, Attack_Family)
    benign_df['Capture_ID'] = 'BENIGN_MASTER'
    benign_df['Attack_Name'] = 'None'
    benign_df['Attack_Family'] = 'BENIGN'
    
    merged_dfs = [benign_df]
    
    # 3. Load & Validate Attacks
    attack_dir = 'data/dataset_v3/attacks'
    os.makedirs(attack_dir, exist_ok=True)
    attack_files = glob.glob(f"{attack_dir}/*.csv")
    
    if not attack_files:
        print(f"\n[WARNING] No attack files found in {attack_dir}. Please collect attack data as per the specification.")
    
    for f in attack_files:
        fname = os.path.basename(f)
        print(f"\nValidating {fname}...")
        df = pd.read_csv(f, on_bad_lines='skip', low_memory=False)
        df.columns = df.columns.str.strip()
        
        # Schema Validation
        missing_features = [col for col in required_features if col not in df.columns]
        if missing_features:
            print(f"  [ERROR] Missing features in {fname}: {missing_features}")
            continue
            
        # Metadata Validation
        missing_meta = [col for col in required_metadata if col not in df.columns]
        if missing_meta:
            print(f"  [ERROR] Missing metadata columns in {fname}: {missing_meta}")
            continue
            
        # Label Validation
        invalid_labels = df[~df['Label'].isin(valid_labels)]['Label'].unique()
        if len(invalid_labels) > 0:
            print(f"  [ERROR] Invalid labels found in {fname}: {invalid_labels}. Allowed: {valid_labels}")
            continue
            
        # Statistics
        print(f"  [OK] Validated {len(df)} rows.")
        merged_dfs.append(df)
        
    # 4. Merge
    print("\nMerging all validated datasets...")
    final_df = pd.concat(merged_dfs, ignore_index=True)
    
    # 5. Shuffle
    print("Shuffling (random_state=42)...")
    final_df = final_df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # 6. Train/Test Split (80/20)
    print("Performing 80/20 Train/Test Split...")
    train_df, test_df = train_test_split(final_df, test_size=0.2, random_state=42, stratify=final_df['Label'])
    
    # Save
    train_path = 'data/dataset_v3/xgboost_training_v3.csv'
    test_path = 'data/dataset_v3/xgboost_testing_v3.csv'
    
    print(f"Saving {train_path} ({len(train_df)} rows)...")
    train_df.to_csv(train_path, index=False)
    
    print(f"Saving {test_path} ({len(test_df)} rows)...")
    test_df.to_csv(test_path, index=False)
    
    print("\nDataset V3 Pipeline Complete.")

if __name__ == "__main__":
    build_v3_dataset()

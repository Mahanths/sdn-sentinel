import os
import glob
import json
import pandas as pd
import numpy as np
import hashlib

def generate_hash(filepath):
    h = hashlib.sha256()
    with open(filepath, 'rb') as file:
        while chunk := file.read(8192):
            h.update(chunk)
    return h.hexdigest()

def build_master_benign():
    print("Starting Phase 1: Build Master Benign Dataset")
    
    # Load contract
    contract_path = 'scripts/dataset_v3/feature_contract.json'
    with open(contract_path, 'r') as f:
        contract = json.load(f)
        
    required_features = [f['name'] for f in contract['features']]
    benign_labels = [label.lower() for label in contract['labels']['benign_labels']]
    
    # CICIDS2018 CSVs
    dataset_dir = '/home/mahanth-s/sdnproject_backup_2026-04-23_COMPLETE/sdnproject/zerotrust_framework/MachineLearningCVE'
    csv_files = glob.glob(f"{dataset_dir}/*.csv")
    
    if not csv_files:
        print("No CSV files found.")
        return
        
    master_df_list = []
    
    audit_data = []
    
    for csv_file in csv_files:
        fname = os.path.basename(csv_file)
        print(f"\nProcessing {fname}...")
        
        try:
            # The CICIDS files are large, so pandas handles them with low_memory=False
            df = pd.read_csv(csv_file, on_bad_lines='skip', low_memory=False)
            
            # Clean headers
            df.columns = df.columns.str.strip()
            
            feature_aliases = {
                'Total Fwd Packets': 'Tot Fwd Pkts',
                'Total Backward Packets': 'Tot Bwd Pkts',
                'Total Length of Fwd Packets': 'TotLen Fwd Pkts',
                'Total Length of Bwd Packets': 'TotLen Bwd Pkts',
                'Fwd Packet Length Max': 'Fwd Pkt Len Max',
                'Fwd Packet Length Min': 'Fwd Pkt Len Min',
                'Fwd Packet Length Mean': 'Fwd Pkt Len Mean',
                'Fwd Packet Length Std': 'Fwd Pkt Len Std',
                'Bwd Packet Length Max': 'Bwd Pkt Len Max',
                'Bwd Packet Length Min': 'Bwd Pkt Len Min',
                'Bwd Packet Length Mean': 'Bwd Pkt Len Mean',
                'Bwd Packet Length Std': 'Bwd Pkt Len Std',
                'Fwd IAT Total': 'Fwd IAT Tot',
                'Bwd IAT Total': 'Bwd IAT Tot',
                'Flow Bytes/s': 'Flow Byts/s',
                'Flow Packets/s': 'Flow Pkts/s',
                'Fwd Packets/s': 'Fwd Pkts/s',
                'Bwd Packets/s': 'Bwd Pkts/s',
                'Min Packet Length': 'Pkt Len Min',
                'Max Packet Length': 'Pkt Len Max',
                'Packet Length Mean': 'Pkt Len Mean',
                'Packet Length Std': 'Pkt Len Std',
                'Fwd Header Length': 'Fwd Header Len',
                'Bwd Header Length': 'Bwd Header Len'
            }
            df.rename(columns=feature_aliases, inplace=True)
            
            # 1. Schema Check
            name_map = {}
            for j_name in required_features:
                matched = False
                for c_name in df.columns:
                    if c_name.lower().replace(' ', '') == j_name.lower().replace(' ', '') or c_name.strip() == j_name.strip():
                        name_map[c_name] = j_name
                        matched = True
                        break
                        
            # Keep only the features + Label
            cols_to_keep = list(name_map.keys())
            
            label_col = None
            for c in df.columns:
                if c.lower().strip() == 'label':
                    label_col = c
                    cols_to_keep.append(c)
                    break
                    
            if not label_col or len(name_map) != 40:
                print(f"Schema mismatch in {fname}. Skipped. Found {len(name_map)} features.")
                continue
                
            df = df[cols_to_keep].copy()
            
            # Rename to standard names
            df.rename(columns=name_map, inplace=True)
            df.rename(columns={label_col: 'Label'}, inplace=True)
            
            # Count stats before filtering
            total_rows = len(df)
            
            # Filter Benign
            benign_mask = df['Label'].astype(str).str.lower().str.strip().isin(benign_labels)
            benign_df = df[benign_mask].copy()
            
            benign_rows = len(benign_df)
            attack_rows = total_rows - benign_rows
            
            print(f"Total Rows: {total_rows} | Benign: {benign_rows} | Attack Removed: {attack_rows}")
            
            if benign_rows > 0:
                master_df_list.append(benign_df)
                
            audit_data.append({
                "Filename": fname,
                "Hash": generate_hash(csv_file),
                "Total Rows": total_rows,
                "Benign Rows": benign_rows,
                "Attack Rows Removed": attack_rows
            })
            
        except Exception as e:
            print(f"Error processing {fname}: {e}")
            
    print("\nMerging benign datasets...")
    # Append rows in dataset order
    master_benign_df = pd.concat(master_df_list, ignore_index=True)
    
    print("Saving master_benign_raw.csv...")
    os.makedirs('data/dataset_v3', exist_ok=True)
    master_benign_df.to_csv('data/dataset_v3/master_benign_raw.csv', index=False)
    
    # Cleaning
    print("\nCleaning data...")
    initial_len = len(master_benign_df)
    master_benign_df.drop_duplicates(inplace=True)
    duplicates_removed = initial_len - len(master_benign_df)
    
    # Replace Inf with NaN, then drop NaNs
    master_benign_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    master_benign_df.dropna(inplace=True)
    
    final_len = len(master_benign_df)
    nans_infs_removed = (initial_len - duplicates_removed) - final_len
    
    print(f"Duplicates removed: {duplicates_removed}")
    print(f"NaNs/Infs removed: {nans_infs_removed}")
    print(f"Final clean rows: {final_len}")
    
    print("Saving master_benign_clean.csv...")
    master_benign_df.to_csv('data/dataset_v3/master_benign_clean.csv', index=False)
    
    # Generate HTML report
    print("\nGenerating Audit Report...")
    html_content = "<h1>Dataset V3 - Master Benign Audit Report</h1>\n"
    html_content += "<h2>Files Processed</h2>\n"
    html_content += pd.DataFrame(audit_data).to_html(index=False)
    
    html_content += "<h2>Cleaning Stats</h2>\n"
    html_content += f"<p>Total Raw Benign Rows: {initial_len}</p>\n"
    html_content += f"<p>Duplicates Removed: {duplicates_removed}</p>\n"
    html_content += f"<p>NaN/Inf Rows Removed: {nans_infs_removed}</p>\n"
    html_content += f"<p><strong>Final Clean Rows: {final_len}</strong></p>\n"
    
    html_content += "<h2>Feature Statistics (Sample)</h2>\n"
    # We only take a sample for describing, or describe might take too long
    html_content += master_benign_df.describe().to_html()
    
    with open('data/dataset_v3/dataset_v3_report.html', 'w') as f:
        f.write(html_content)
        
    print("Audit Report saved to data/dataset_v3/dataset_v3_report.html")

if __name__ == "__main__":
    build_master_benign()

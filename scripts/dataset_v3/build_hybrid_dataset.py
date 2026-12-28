#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import yaml
import gc
import datetime
import pyarrow as pa
import pyarrow.parquet as pq

MANIFEST_PATH = "/home/mahanth-s/sdnproject/data/reports/dataset_manifest.md"
FEATURE_MAPPING = "/home/mahanth-s/sdnproject/data/feature_mapping.yaml"
COMPATIBILITY_REPORT = "/home/mahanth-s/sdnproject/data/reports/dataset_compatibility_report.md"

OUTPUT_BENIGN = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Benign_v3.parquet"
OUTPUT_ATTACK = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Attack_v3.parquet"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/dataset_lineage.md"

CHUNK_SIZE = 100000
MAX_ROWS_PER_CLASS = 2000000  # Cap at 2M rows to stay well within VM memory limits for IF and XGBoost

def standardize_label(raw_label):
    if not isinstance(raw_label, str):
        raw_label = str(raw_label)
    label = raw_label.strip()
    upper_lbl = label.upper()
    
    if 'BENIGN' in upper_lbl or 'NORMAL' in upper_lbl: return 'BENIGN'
    if 'DDOS' in upper_lbl: return 'DDOS'
    if 'DOS' in upper_lbl: return 'DOS'
    if 'PORTSCAN' in upper_lbl or 'PORT SCAN' in upper_lbl: return 'PORTSCAN'
    if 'BRUTE' in upper_lbl or 'PATATOR' in upper_lbl: return 'BRUTE_FORCE'
    if 'BOT' in upper_lbl: return 'BOT'
    if 'WEB' in upper_lbl or 'SQL' in upper_lbl or 'XSS' in upper_lbl: return 'WEB_ATTACK'
    if 'INFILTRATION' in upper_lbl or 'INFILTERATION' in upper_lbl: return 'INFILTRATION'
    if 'HEARTBLEED' in upper_lbl: return 'HEARTBLEED'
    
    return 'UNKNOWN_ATTACK'

def load_feature_mapping():
    with open(FEATURE_MAPPING, 'r') as f:
        data = yaml.safe_load(f)
    mapping = {}
    required_features = []
    for feature in data.get('features', []):
        std_name = feature['name']
        required_features.append(std_name)
        mapping[std_name.lower()] = std_name
        for alias in feature.get('aliases', []):
            mapping[alias.lower()] = std_name
    return mapping, required_features

def get_tier_1_datasets():
    datasets = []
    if not os.path.exists(COMPATIBILITY_REPORT):
        return datasets
        
    with open(COMPATIBILITY_REPORT, 'r') as f:
        lines = f.readlines()
        
    current_file = None
    for line in lines:
        if line.startswith('## '):
            current_file = line.replace('## ', '').strip()
        elif line.startswith('**Classification:** `Tier 1:'):
            datasets.append(current_file)
            
    manifest_datasets = {}
    with open(MANIFEST_PATH, 'r') as f:
        manifest_lines = f.readlines()
    
    in_table = False
    headers = []
    for line in manifest_lines:
        if line.startswith('| Absolute Path |'):
            headers = [h.strip() for h in line.split('|')[1:-1]]
            in_table = True
            continue
        if line.startswith('|---'):
            continue
        if in_table and line.startswith('|'):
            row = [v.strip() for v in line.split('|')[1:-1]]
            entry = dict(zip(headers, row))
            manifest_datasets[entry['Filename']] = entry
            
    tier_1_paths = []
    for f in datasets:
        if f in manifest_datasets:
            tier_1_paths.append(manifest_datasets[f])
            
    return tier_1_paths

def get_mapped_columns(df_columns, mapping):
    col_map = {}
    for col in df_columns:
        clean_col = col.strip().lower()
        if clean_col in mapping:
            col_map[col] = mapping[clean_col]
    return col_map

def clean_data(df, required_features):
    initial_rows = len(df)
    
    # 1. Force numeric conversion. Datasets loaded as Objects (strings) cause failure.
    for f in required_features:
        if f in df.columns:
            df[f] = pd.to_numeric(df[f], errors='coerce')
            
    # 2. Handle Inf by converting to NaN, then drop NaNs
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=required_features)
    
    # 3. Filter corrupted negative values (e.g. -32 Billion header length, -4ms flow duration)
    # All 40 CICIDS features (sizes, counts, durations, rates, std deviations) must be >= 0
    mask = (df[required_features] >= 0).all(axis=1)
    df = df[mask]
        
    dropped = initial_rows - len(df)
    return df, dropped

def build_datasets():
    print("Starting Phase C, D, and G: Hybrid Dataset Generation (Streaming Parquet Edition)")
    
    mapping, required_features = load_feature_mapping()
    tier_1 = get_tier_1_datasets()
    
    print(f"Found {len(tier_1)} Tier 1 Datasets.")
    
    lineage = {
        "benign": {"total_rows": 0, "sources": {}},
        "attack": {"total_rows": 0, "sources": {}}
    }
    
    os.makedirs(os.path.dirname(OUTPUT_BENIGN), exist_ok=True)
    os.makedirs(os.path.dirname(OUTPUT_REPORT), exist_ok=True)
    
    # Define schema explicitly to ensure consistent types across chunks
    fields = [(f, pa.float64()) for f in required_features]
    fields.append(('Label', pa.string()))
    schema = pa.schema(fields)
    
    writer_benign = pq.ParquetWriter(OUTPUT_BENIGN, schema)
    writer_attack = pq.ParquetWriter(OUTPUT_ATTACK, schema)
    
    try:
        for i, entry in enumerate(tier_1):
            filepath = entry['Absolute Path']
            filename = entry['Filename']
            enc = entry.get("Encoding", "utf-8")
            delim = entry.get("Delimiter", "','").strip("'")
            
            print(f"[{i+1}/{len(tier_1)}] Processing {filename}...")
            
            try:
                # Use a random sampling fraction if the dataset is massive, just to ensure diversity 
                # instead of purely grabbing the first 2 million rows of the entire pool.
                iterator = pd.read_csv(filepath, chunksize=CHUNK_SIZE, encoding=enc, sep=delim, low_memory=False)
                
                # Check column headers from first chunk
                try:
                    first_chunk = next(iterator)
                except StopIteration:
                    continue
                    
                label_cols = [c for c in first_chunk.columns if 'label' in c.lower()]
                if not label_cols:
                    print(f"  Skipping {filename}: No label column found.")
                    continue
                    
                label_col = label_cols[0]
                col_map = get_mapped_columns(first_chunk.columns, mapping)
                col_map[label_col] = 'Label'
                
                def process_chunk(chunk):
                    nonlocal lineage, schema
                    
                    chunk = chunk.rename(columns=col_map)
                    
                    missing = [f for f in required_features if f not in chunk.columns]
                    if missing:
                        return
                        
                    chunk, dropped = clean_data(chunk, required_features)
                    if len(chunk) == 0:
                        return
                        
                    chunk['Label'] = chunk['Label'].apply(standardize_label)
                    
                    # Ensure strict order and float64 type for features
                    chunk_final = chunk[required_features + ['Label']].copy()
                    for f in required_features:
                        chunk_final[f] = chunk_final[f].astype(np.float64)
                    
                    # Split
                    b_mask = chunk_final['Label'] == 'BENIGN'
                    b_chunk = chunk_final[b_mask]
                    a_chunk = chunk_final[~b_mask]
                    
                    # Optional: Subsample to keep dataset size manageable
                    if len(b_chunk) > 0 and lineage["benign"]["total_rows"] < MAX_ROWS_PER_CLASS:
                        # Only take what we need to hit the cap
                        take_b = min(len(b_chunk), MAX_ROWS_PER_CLASS - lineage["benign"]["total_rows"])
                        b_chunk = b_chunk.iloc[:take_b]
                        
                        table_b = pa.Table.from_pandas(b_chunk, schema=schema, preserve_index=False)
                        writer_benign.write_table(table_b)
                        lineage["benign"]["total_rows"] += len(b_chunk)
                        lineage["benign"]["sources"][filename] = lineage["benign"]["sources"].get(filename, 0) + len(b_chunk)
                        
                    if len(a_chunk) > 0 and lineage["attack"]["total_rows"] < MAX_ROWS_PER_CLASS:
                        take_a = min(len(a_chunk), MAX_ROWS_PER_CLASS - lineage["attack"]["total_rows"])
                        a_chunk = a_chunk.iloc[:take_a]
                        
                        table_a = pa.Table.from_pandas(a_chunk, schema=schema, preserve_index=False)
                        writer_attack.write_table(table_a)
                        lineage["attack"]["total_rows"] += len(a_chunk)
                        lineage["attack"]["sources"][filename] = lineage["attack"]["sources"].get(filename, 0) + len(a_chunk)
                        
                # Process first chunk
                process_chunk(first_chunk)
                
                # Process rest
                for chunk in iterator:
                    process_chunk(chunk)
                    
                    # Early stop if we hit caps for both classes to save hours of processing
                    if lineage["benign"]["total_rows"] >= MAX_ROWS_PER_CLASS and lineage["attack"]["total_rows"] >= MAX_ROWS_PER_CLASS:
                        print("  Reached max rows for both classes. Stopping early.")
                        break
                        
            except Exception as e:
                print(f"  Error processing {filename}: {e}")
                
            # Check cap between files
            if lineage["benign"]["total_rows"] >= MAX_ROWS_PER_CLASS and lineage["attack"]["total_rows"] >= MAX_ROWS_PER_CLASS:
                print("Global dataset caps reached. Completing extraction.")
                break
                
    finally:
        writer_benign.close()
        writer_attack.close()
        
    print(f"Finished writing {lineage['benign']['total_rows']:,} benign rows and {lineage['attack']['total_rows']:,} attack rows.")
    
    # Write Lineage Report
    with open(OUTPUT_REPORT, "w") as f:
        f.write("# Dataset Lineage\n\n")
        f.write(f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write("## Hybrid_Benign_v3.parquet\n")
        f.write(f"- **Final Rows:** {lineage['benign']['total_rows']:,}\n")
        f.write("- **Sources:**\n")
        for src, count in sorted(lineage["benign"]["sources"].items(), key=lambda x: x[1], reverse=True):
            f.write(f"  - `{src}`: {count:,} rows\n")
            
        f.write("\n## Hybrid_Attack_v3.parquet\n")
        f.write(f"- **Final Rows:** {lineage['attack']['total_rows']:,}\n")
        f.write("- **Sources:**\n")
        for src, count in sorted(lineage["attack"]["sources"].items(), key=lambda x: x[1], reverse=True):
            f.write(f"  - `{src}`: {count:,} rows\n")
            
    print(f"Lineage report written to {OUTPUT_REPORT}")

if __name__ == "__main__":
    build_datasets()

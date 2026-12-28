#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import datetime
import json
from pathlib import Path
import re

MANIFEST_PATH = "/home/mahanth-s/sdnproject/data/reports/dataset_manifest.md"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/dataset_inventory_report.md"
CHUNK_SIZE = 100000

# To standardize labels
LABEL_MAPPING = {
    'BENIGN': 'BENIGN',
    'Normal': 'BENIGN',
    'DoS Hulk': 'DOS_HULK',
    'DoS GoldenEye': 'DOS_GOLDENEYE',
    'DoS slowloris': 'DOS_SLOWLORIS',
    'DoS Slowhttptest': 'DOS_SLOWHTTPTEST',
    'DDoS': 'DDOS',
    'PortScan': 'PORTSCAN',
    'FTP-Patator': 'BRUTE_FORCE',
    'SSH-Patator': 'BRUTE_FORCE',
    'Bot': 'BOT',
    'Web Attack  Brute Force': 'WEB_ATTACK',
    'Web Attack  XSS': 'WEB_ATTACK',
    'Web Attack  Sql Injection': 'WEB_ATTACK',
    'Infiltration': 'INFILTRATION',
    'Heartbleed': 'HEARTBLEED'
}

def standardize_label(raw_label):
    if not isinstance(raw_label, str):
        raw_label = str(raw_label)
    label = raw_label.strip()
    
    # Exact match
    if label in LABEL_MAPPING:
        return LABEL_MAPPING[label]
        
    # Heuristic matching
    upper_lbl = label.upper()
    if 'BENIGN' in upper_lbl or 'NORMAL' in upper_lbl:
        return 'BENIGN'
    if 'DDOS' in upper_lbl:
        return 'DDOS'
    if 'DOS' in upper_lbl:
        return 'DOS'
    if 'PORTSCAN' in upper_lbl or 'PORT SCAN' in upper_lbl:
        return 'PORTSCAN'
    if 'BRUTE' in upper_lbl or 'PATATOR' in upper_lbl:
        return 'BRUTE_FORCE'
    if 'BOT' in upper_lbl:
        return 'BOT'
    if 'WEB' in upper_lbl:
        return 'WEB_ATTACK'
    if 'INFILTRATION' in upper_lbl:
        return 'INFILTRATION'
        
    return 'UNKNOWN_ATTACK'

def get_binary_label(std_label):
    return 0 if std_label == 'BENIGN' else 1

def extract_datasets_from_manifest():
    datasets = []
    if not os.path.exists(MANIFEST_PATH):
        print(f"Error: Manifest not found at {MANIFEST_PATH}")
        return datasets
        
    with open(MANIFEST_PATH, 'r') as f:
        lines = f.readlines()
        
    # Find the table rows
    in_table = False
    headers = []
    for line in lines:
        if line.startswith('| Absolute Path |'):
            headers = [h.strip() for h in line.split('|')[1:-1]]
            in_table = True
            continue
        if line.startswith('|---'):
            continue
            
        if in_table and line.startswith('|'):
            row = [v.strip() for v in line.split('|')[1:-1]]
            entry = dict(zip(headers, row))
            datasets.append(entry)
    
    return datasets

def process_dataset(filepath, encoding='utf-8', delimiter=','):
    stats = {
        "filename": os.path.basename(filepath),
        "total_rows": 0,
        "total_columns": 0,
        "memory_mb": 0.0,
        "features": [],
        "label_column": "None",
        "raw_label_counts": {},
        "std_label_counts": {},
        "binary_label_counts": {},
        "missing_values_total": 0,
        "infinite_values_total": 0,
        "duplicate_rows": 0,
        "numeric_cols": 0,
        "categorical_cols": 0,
        "time_cols": 0
    }
    
    try:
        # Read the first chunk to get structure
        iterator = pd.read_csv(filepath, chunksize=CHUNK_SIZE, encoding=encoding, sep=delimiter, low_memory=False)
        first_chunk = next(iterator)
        
        # Clean column names
        first_chunk.columns = first_chunk.columns.str.strip()
        stats["total_columns"] = len(first_chunk.columns)
        stats["features"] = list(first_chunk.columns)
        
        # Find label column
        label_cols = [c for c in first_chunk.columns if 'label' in c.lower()]
        label_col = label_cols[0] if label_cols else None
        stats["label_column"] = label_col if label_col else "Not Found"
        
        # Count types
        stats["numeric_cols"] = len(first_chunk.select_dtypes(include=np.number).columns)
        stats["time_cols"] = len(first_chunk.select_dtypes(include='datetime').columns)
        stats["categorical_cols"] = stats["total_columns"] - stats["numeric_cols"] - stats["time_cols"]
        
        # We will use a hash set to count exact duplicates
        row_hashes = set()
        
        # Process chunks
        def process_chunk(chunk):
            chunk.columns = chunk.columns.str.strip()
            
            # Row count and memory
            stats["total_rows"] += len(chunk)
            stats["memory_mb"] += chunk.memory_usage(deep=True).sum() / (1024 * 1024)
            
            # Missing and inf
            stats["missing_values_total"] += int(chunk.isnull().sum().sum())
            
            num_cols = chunk.select_dtypes(include=np.number)
            if not num_cols.empty:
                stats["infinite_values_total"] += int(np.isinf(num_cols).sum().sum())
            
            # Duplicates (hash each row to a string)
            # This is relatively slow but memory efficient
            hashes = pd.util.hash_pandas_object(chunk, index=False)
            new_hashes = set(hashes)
            stats["duplicate_rows"] += (len(chunk) - len(new_hashes - row_hashes))
            row_hashes.update(new_hashes)
            
            # Labels
            if label_col and label_col in chunk.columns:
                counts = chunk[label_col].value_counts().to_dict()
                for lbl, count in counts.items():
                    # Raw
                    lbl_str = str(lbl)
                    stats["raw_label_counts"][lbl_str] = stats["raw_label_counts"].get(lbl_str, 0) + count
                    
                    # Std
                    std_lbl = standardize_label(lbl_str)
                    stats["std_label_counts"][std_lbl] = stats["std_label_counts"].get(std_lbl, 0) + count
                    
                    # Binary
                    bin_lbl = get_binary_label(std_lbl)
                    stats["binary_label_counts"][bin_lbl] = stats["binary_label_counts"].get(bin_lbl, 0) + count
        
        # Process first chunk
        process_chunk(first_chunk)
        
        # Process remaining chunks
        for chunk in iterator:
            process_chunk(chunk)
            
    except Exception as e:
        print(f"Error processing {filepath}: {e}")
        stats["error"] = str(e)
        
    return stats

def main():
    print("Starting Dataset Inventory (Phase A)...")
    datasets = extract_datasets_from_manifest()
    
    if not datasets:
        return
        
    all_stats = []
    
    for i, entry in enumerate(datasets):
        path = entry.get("Absolute Path")
        enc = entry.get("Encoding", "utf-8")
        delim = entry.get("Delimiter", "','").strip("'")
        
        if not path or not os.path.exists(path):
            continue
            
        print(f"[{i+1}/{len(datasets)}] Auditing {entry['Filename']}...")
        stats = process_dataset(path, encoding=enc, delimiter=delim)
        all_stats.append(stats)
        
    # Write Report
    os.makedirs(os.path.dirname(OUTPUT_REPORT), exist_ok=True)
    with open(OUTPUT_REPORT, "w") as f:
        f.write("# Phase A & B: Dataset Inventory and Label Standardization\n\n")
        f.write(f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        for stats in all_stats:
            f.write(f"## Dataset: {stats['filename']}\n")
            if "error" in stats:
                f.write(f"**Error:** {stats['error']}\n\n")
                continue
                
            nan_pct = (stats['missing_values_total'] / (stats['total_rows'] * stats['total_columns'])) * 100 if stats['total_rows'] > 0 else 0
            
            f.write(f"- **Rows:** {stats['total_rows']:,}\n")
            f.write(f"- **Columns:** {stats['total_columns']:,} (Numeric: {stats['numeric_cols']}, Categorical: {stats['categorical_cols']}, Time: {stats['time_cols']})\n")
            f.write(f"- **Memory Footprint:** {stats['memory_mb']:.2f} MB\n")
            f.write(f"- **Label Column:** `{stats['label_column']}`\n")
            f.write(f"- **Missing Values (NaN):** {stats['missing_values_total']:,} ({nan_pct:.4f}%)\n")
            f.write(f"- **Infinite Values:** {stats['infinite_values_total']:,}\n")
            f.write(f"- **Duplicate Rows (Exact):** {stats['duplicate_rows']:,}\n")
            
            f.write("\n**Raw Labels:**\n")
            for lbl, c in stats['raw_label_counts'].items():
                f.write(f"  - `{lbl}`: {c:,}\n")
                
            f.write("\n**Standardized Labels:**\n")
            for lbl, c in stats['std_label_counts'].items():
                f.write(f"  - `{lbl}`: {c:,}\n")
                
            f.write("\n**Binary Labels:**\n")
            for lbl, c in stats['binary_label_counts'].items():
                lbl_name = "ATTACK (1)" if lbl == 1 else "BENIGN (0)"
                f.write(f"  - `{lbl_name}`: {c:,}\n")
                
            f.write("\n---\n")
            
    print(f"\nInventory complete! Report generated at: {OUTPUT_REPORT}")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import yaml
import datetime
from pathlib import Path

MANIFEST_PATH = "/home/mahanth-s/sdnproject/data/reports/dataset_manifest.md"
FEATURE_MAPPING = "/home/mahanth-s/sdnproject/data/feature_mapping.yaml"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/dataset_compatibility_report.md"
CHUNK_SIZE = 100000

def load_feature_mapping():
    with open(FEATURE_MAPPING, 'r') as f:
        data = yaml.safe_load(f)
        
    mapping = {}
    required_features = []
    
    for feature in data.get('features', []):
        std_name = feature['name']
        required_features.append(std_name)
        
        # Map std_name to itself
        mapping[std_name.lower()] = std_name
        
        # Map aliases
        for alias in feature.get('aliases', []):
            mapping[alias.lower()] = std_name
            
    return mapping, required_features

def get_mapped_columns(df_columns, mapping):
    col_map = {}
    for col in df_columns:
        clean_col = col.strip().lower()
        if clean_col in mapping:
            col_map[col] = mapping[clean_col]
    return col_map

def process_dataset(filepath, mapping, required_features, encoding='utf-8', delimiter=','):
    stats = {
        "filename": os.path.basename(filepath),
        "tier": "Tier 4: Reject",
        "missing_features": [],
        "mapped_features": 0,
        "feature_stats": {}
    }
    
    try:
        iterator = pd.read_csv(filepath, chunksize=CHUNK_SIZE, encoding=encoding, sep=delimiter, low_memory=False)
        first_chunk = next(iterator)
        
        col_map = get_mapped_columns(first_chunk.columns, mapping)
        stats["mapped_features"] = len(set(col_map.values()))
        
        missing = [f for f in required_features if f not in col_map.values()]
        stats["missing_features"] = missing
        
        if len(missing) == 0:
            if len(col_map) == len(required_features):
                stats["tier"] = "Tier 1: Perfect Match"
            else:
                stats["tier"] = "Tier 2: Requires Mapping (Has extra or renamed features)"
        else:
            if stats["mapped_features"] >= 30:
                stats["tier"] = "Tier 3: Research Only (Missing some features)"
            else:
                stats["tier"] = "Tier 4: Reject (Missing too many features)"
                
        # If it's Tier 1 or 2, calculate min/max/mean
        if stats["tier"] in ["Tier 1: Perfect Match", "Tier 2: Requires Mapping (Has extra or renamed features)"]:
            # Initialize running stats
            running_stats = {f: {'count': 0, 'sum': 0.0, 'min': float('inf'), 'max': float('-inf')} for f in required_features}
            
            def process_chunk(chunk):
                # Rename columns
                chunk = chunk.rename(columns=col_map)
                for f in required_features:
                    if f in chunk.columns:
                        s = pd.to_numeric(chunk[f], errors='coerce').dropna()
                        if len(s) > 0:
                            running_stats[f]['count'] += len(s)
                            running_stats[f]['sum'] += s.sum()
                            running_stats[f]['min'] = min(running_stats[f]['min'], s.min())
                            running_stats[f]['max'] = max(running_stats[f]['max'], s.max())
            
            process_chunk(first_chunk)
            for chunk in iterator:
                process_chunk(chunk)
                
            stats["feature_stats"] = running_stats
            
    except Exception as e:
        print(f"Error processing {filepath}: {e}")
        stats["error"] = str(e)
        
    return stats

def extract_datasets_from_manifest():
    datasets = []
    if not os.path.exists(MANIFEST_PATH):
        return datasets
    with open(MANIFEST_PATH, 'r') as f:
        lines = f.readlines()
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

def main():
    print("Starting Feature Compatibility Audit (Phase E & F)...")
    
    mapping, required_features = load_feature_mapping()
    print(f"Loaded {len(required_features)} required features from mapping.")
    
    datasets = extract_datasets_from_manifest()
    all_stats = []
    
    for i, entry in enumerate(datasets):
        path = entry.get("Absolute Path")
        enc = entry.get("Encoding", "utf-8")
        delim = entry.get("Delimiter", "','").strip("'")
        
        if not path or not os.path.exists(path):
            continue
            
        print(f"[{i+1}/{len(datasets)}] Auditing Features: {entry['Filename']}...")
        stats = process_dataset(path, mapping, required_features, encoding=enc, delimiter=delim)
        all_stats.append(stats)
        
    # Write Report
    os.makedirs(os.path.dirname(OUTPUT_REPORT), exist_ok=True)
    with open(OUTPUT_REPORT, "w") as f:
        f.write("# Phase E & F: Dataset Compatibility Report\n\n")
        f.write(f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        for stats in all_stats:
            f.write(f"## {stats['filename']}\n")
            if "error" in stats:
                f.write(f"**Error:** {stats['error']}\n\n")
                continue
                
            f.write(f"**Classification:** `{stats['tier']}`\n")
            f.write(f"**Mapped Features:** {stats['mapped_features']} / {len(required_features)}\n")
            
            if stats['missing_features']:
                f.write("**Missing Features:**\n")
                for mf in stats['missing_features']:
                    f.write(f"- `{mf}`\n")
                    
            if stats["feature_stats"]:
                f.write("\n**Feature Distributions (First Pass):**\n")
                f.write("| Feature | Min | Mean | Max |\n")
                f.write("|---|---|---|---|\n")
                for feat, s in stats["feature_stats"].items():
                    if s['count'] > 0:
                        mean = s['sum'] / s['count']
                        f.write(f"| {feat} | {s['min']:.2f} | {mean:.2f} | {s['max']:.2f} |\n")
                    else:
                        f.write(f"| {feat} | N/A | N/A | N/A |\n")
                        
            f.write("\n---\n")
            
    print(f"\nFeature Audit complete! Report generated at: {OUTPUT_REPORT}")

if __name__ == "__main__":
    main()

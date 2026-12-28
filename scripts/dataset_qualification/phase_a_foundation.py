#!/usr/bin/env python3
import os
import hashlib
import time
import json
import traceback
import pandas as pd
import numpy as np
from datetime import datetime
from collections import Counter

# Configuration
VERSION = "1.1"
DATASET_DIRS = [
    "/home/mahanth-s/datasets",
    "/home/mahanth-s/CICIDS2018",
    "/home/mahanth-s/CICIDS2018_ML",
    "/home/mahanth-s/MachineLearningCSV"
]
DOC_DIR = "/home/mahanth-s/report_of _datasets"
OUT_DIR = "/home/mahanth-s/sdnproject/docs/dataset_qualification"
FAILURE_LOG = os.path.join(OUT_DIR, "audit_failures.log")
LARGE_DATASET_THRESHOLD = 1 * 1024 * 1024 * 1024 # 1 GB
CHUNKSIZE = 100000

def log_failure(ds_name, exception_str, stage):
    with open(FAILURE_LOG, "a") as f:
        timestamp = datetime.now().isoformat()
        f.write(f"[{timestamp}] Dataset: {ds_name} | Stage: {stage} | Error: {exception_str}\n")

def get_sha256(path):
    t0 = time.time()
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest(), time.time() - t0

def guess_dataset_type(columns):
    cols_lower = [c.strip().lower() for c in columns]
    is_cic = any("flow iat" in c for c in cols_lower) or any("tot fwd pkts" in c for c in cols_lower)
    is_packet = any(x in c for c in cols_lower for x in ["payload", "eth_type", "ip_ttl", "tcp_flags"]) and not is_cic
    is_flow = any("duration" in c for c in cols_lower) or is_cic
    
    desc = []
    if is_flow: desc.append("Flow-level")
    if is_packet: desc.append("Packet-level")
    if is_cic: desc.append("CICFlowMeter-derived")
    return ", ".join(desc) if desc else "Unknown"

def categorize_feature(col_name):
    c = col_name.lower()
    if any(x in c for x in ['label', 'class', 'attack']): return "Label"
    if any(x in c for x in ['duration', 'iat', 'time', 'active', 'idle']): return "Timing"
    if any(x in c for x in ['flag', 'psh', 'urg', 'fin', 'syn', 'rst', 'ack', 'ece', 'cwe']): return "TCP Flags"
    if any(x in c for x in ['win', 'window']): return "Window Information"
    if any(x in c for x in ['header', 'hdr']): return "Header Features"
    if any(x in c for x in ['pkt', 'packet', 'len', 'length', 'size', 'byte', 'bulk']): return "Packet Statistics"
    if any(x in c for x in ['port', 'ip', 'protocol', 'flow id', 'mac']): return "Basic Flow"
    return "Other"

def get_informational_score(dup_rows, dup_cols, missing, infinite, parse_success):
    integrity = 20
    if isinstance(dup_rows, (int, float)) and dup_rows > 0: integrity -= 2
    if isinstance(dup_cols, (int, float)) and dup_cols > 0: integrity -= 2
    
    completeness = 20
    if missing > 0: completeness -= 2
    if infinite > 0: completeness -= 2
    
    doc = 10
    parse = 20 if parse_success else 0
    
    return {
        "Integrity": f"{integrity}/20",
        "Completeness": f"{completeness}/20",
        "Documentation": f"{doc}/10",
        "Parse Success": f"{parse}/20"
    }

def process_labels(label_counts_dict, rows):
    total_unique = len(label_counts_dict)
    label_type = "Binary" if total_unique == 2 else ("Multiclass" if total_unique > 2 else "None")
    
    sus_benign, sus_attack, sus_unknown = [], [], []
    for lbl in label_counts_dict.keys():
        l_str = str(lbl).lower()
        if 'benign' in l_str or 'normal' in l_str:
            sus_benign.append(str(lbl))
        elif total_unique == 2 and not ('benign' in l_str or 'normal' in l_str):
            sus_attack.append(str(lbl))
        elif any(atk in l_str for atk in ['dos', 'ddos', 'bot', 'scan', 'web', 'brute', 'patator', 'infiltration']):
            sus_attack.append(str(lbl))
        else:
            sus_unknown.append(str(lbl))
            
    df_labels = pd.DataFrame({
        "Label": list(label_counts_dict.keys()),
        "Count": list(label_counts_dict.values())
    })
    if rows > 0:
        df_labels["Percentage"] = (df_labels["Count"] / rows) * 100
    else:
        df_labels["Percentage"] = 0
        
    label_str = "<br>".join([f"{row['Label']}: {row['Count']} ({row['Percentage']:.2f}%)" for _, row in df_labels.iterrows()])
    
    metadata = {
        "total_unique": total_unique,
        "type": label_type,
        "suspected_benign": sus_benign,
        "suspected_attack": sus_attack,
        "suspected_unknown": sus_unknown
    }
    
    return df_labels, label_str, metadata

def stage1_discovery():
    print(f"=== Stage 1: Dataset Discovery (v{VERSION}) ===")
    inventory = []
    files_found = []
    
    for d in DATASET_DIRS:
        if not os.path.exists(d): continue
        for root, dirs, files in os.walk(d):
            for f in files:
                if f.endswith('.csv'):
                    files_found.append(os.path.join(root, f))
    
    files_found.sort()
    
    for idx, path in enumerate(files_found):
        stat = os.stat(path)
        ds_id = f"DS-{idx+1:04d}"
        filename = os.path.basename(path)
        inventory.append({
            "dataset_id": ds_id,
            "filename": filename,
            "dataset_name": filename.replace('.csv', ''),
            "full_path": path,
            "size_bytes": stat.st_size,
            "modified_date": time.ctime(stat.st_mtime),
            "source_dir": os.path.dirname(path)
        })
    
    pd.DataFrame(inventory).to_csv(os.path.join(OUT_DIR, "dataset_inventory.csv"), index=False)
    print(f"Discovered {len(inventory)} datasets.")
    return inventory

def stage2_docs():
    print("=== Stage 2: Documentation Collection ===")
    docs = []
    if os.path.exists(DOC_DIR):
        for root, dirs, files in os.walk(DOC_DIR):
            for f in files:
                if f.endswith(('.md', '.txt', '.pdf')):
                    path = os.path.join(root, f)
                    docs.append({
                        "filename": f,
                        "full_path": path,
                        "size_bytes": os.stat(path).st_size
                    })
    
    out_path = os.path.join(OUT_DIR, "dataset_documentation_index.md")
    with open(out_path, "w") as f:
        f.write(f"# Dataset Documentation Index\n\nDataset Qualification Framework Version {VERSION}\n\n")
        f.write("| Filename | Path | Size (Bytes) |\n")
        f.write("|----------|------|--------------|\n")
        for d in docs:
            f.write(f"| {d['filename']} | `{d['full_path']}` | {d['size_bytes']} |\n")

def stage3_and_4(inventory):
    print("=== Stage 3 & 4: Integrity Audit & Feature Inventory ===")
    all_metadata = []
    
    for item in inventory:
        path = item["full_path"]
        filename = item["filename"]
        ds_name = item["dataset_name"]
        ds_id = item["dataset_id"]
        size_bytes = item["size_bytes"]
        
        ds_dir = os.path.join(OUT_DIR, ds_name)
        os.makedirs(ds_dir, exist_ok=True)
        
        metadata_json = os.path.join(ds_dir, "metadata.json")
        integrity_md = os.path.join(ds_dir, "integrity_report.md")
        cols_csv = os.path.join(ds_dir, "columns.csv")
        feat_dict_csv = os.path.join(ds_dir, "feature_dictionary.csv")
        fingerprint_file = os.path.join(ds_dir, "column_fingerprint.sha256")
        labels_csv = os.path.join(ds_dir, "label_summary.csv")
        
        if os.path.exists(metadata_json):
            try:
                with open(metadata_json, "r") as mf:
                    meta = json.load(mf)
                    all_metadata.append(meta)
                print(f"Skipping {ds_id} ({filename}), already audited.")
                continue
            except:
                pass
            
        print(f"Auditing {ds_id}: {filename} (Size: {size_bytes/1024/1024:.2f} MB)...")
        
        try:
            sha256, hash_time = get_sha256(path)
            
            t0 = time.time()
            delimiter = ','
            encoding = 'utf-8'
            
            if size_bytes > LARGE_DATASET_THRESHOLD:
                print("   Large dataset detected, using streaming mode...")
                rows = 0
                missing = 0
                infinite = 0
                dup_rows = "Deferred (Large Dataset)"
                dup_cols = 0
                label_counts = Counter()
                
                feat_dict = []
                all_columns = []
                col_names_exact = []
                label_col = None
                dataset_type = "Unknown"
                mixed_types = False
                empty_cols = 0
                constant_cols = 0
                nullable_tracker = {}
                
                first_chunk = True
                
                for chunk in pd.read_csv(path, chunksize=CHUNKSIZE, low_memory=False, encoding=encoding):
                    rows += len(chunk)
                    
                    if first_chunk:
                        cols = chunk.shape[1]
                        col_names_exact = chunk.columns.tolist()
                        dup_cols = chunk.columns.duplicated().sum()
                        dataset_type = guess_dataset_type(col_names_exact)
                        
                        for c in col_names_exact:
                            c_lower = c.strip().lower()
                            if 'label' in c_lower or c_lower in ['class', 'attack', 'attack_type']:
                                label_col = c
                                break
                                
                        for c in col_names_exact:
                            nullable_tracker[c] = False
                            
                        # Extract type and category from first chunk
                        for idx, col in enumerate(col_names_exact):
                            cat = categorize_feature(col)
                            all_columns.append({"Index": idx, "Column": col, "Type": str(chunk[col].dtype)})
                            feat_dict.append({
                                "Column": col,
                                "Type": str(chunk[col].dtype),
                                "Category": cat,
                                "Nullable": False,
                                "Unique Values": "Deferred (Large Dataset)"
                            })
                            
                        mixed_types = any(chunk[c].apply(type).nunique() > 1 for c in chunk.columns[:10])
                        first_chunk = False
                        
                    missing += chunk.isna().sum().sum()
                    for c in col_names_exact:
                        if not nullable_tracker[c] and chunk[c].isna().any():
                            nullable_tracker[c] = True
                            
                    numeric_df = chunk.select_dtypes(include=[np.number])
                    infinite += np.isinf(numeric_df).sum().sum()
                    
                    if label_col:
                        label_counts.update(chunk[label_col].value_counts().to_dict())
                
                parse_time = time.time() - t0
                
                # Update feat_dict with nullable tracker
                for f in feat_dict:
                    f["Nullable"] = nullable_tracker.get(f["Column"], False)
                
            else:
                # In-memory processing for small datasets
                df = pd.read_csv(path, low_memory=False, encoding=encoding)
                parse_time = time.time() - t0
                
                rows, cols = df.shape
                dup_rows = df.duplicated().sum()
                dup_cols = df.columns.duplicated().sum()
                missing = df.isna().sum().sum()
                numeric_df = df.select_dtypes(include=[np.number])
                infinite = np.isinf(numeric_df).sum().sum()
                
                col_names_exact = df.columns.tolist()
                dataset_type = guess_dataset_type(col_names_exact)
                
                label_col = None
                for c in col_names_exact:
                    c_lower = c.strip().lower()
                    if 'label' in c_lower or c_lower in ['class', 'attack', 'attack_type']:
                        label_col = c
                        break
                        
                if label_col:
                    label_counts = df[label_col].value_counts().to_dict()
                else:
                    label_counts = {}
                    
                feat_dict = []
                all_columns = []
                for idx, col in enumerate(col_names_exact):
                    cat = categorize_feature(col)
                    ctype = str(df[col].dtype)
                    all_columns.append({"Index": idx, "Column": col, "Type": ctype})
                    feat_dict.append({
                        "Column": col,
                        "Type": ctype,
                        "Category": cat,
                        "Nullable": bool(df[col].isna().any()),
                        "Unique Values": df[col].nunique()
                    })
                    
                mixed_types = any(df[c].apply(type).nunique() > 1 for c in df.columns[:10]) 
                empty_cols = df.isna().all().sum()
                constant_cols = sum(1 for c in df.columns if df[c].nunique() <= 1)

            # Outputs (Common for both streaming and in-memory)
            pd.DataFrame(all_columns).to_csv(cols_csv, index=False)
            pd.DataFrame(feat_dict).to_csv(feat_dict_csv, index=False)
            
            col_str = "\n".join(col_names_exact)
            col_hash = hashlib.sha256(col_str.encode('utf-8')).hexdigest()
            with open(fingerprint_file, "w") as f_fp:
                f_fp.write("Column Fingerprint (SHA256)\n\n")
                f_fp.write(col_hash + "\n\n")
                f_fp.write(col_str)
            
            df_labels, label_str, label_meta = process_labels(label_counts, rows)
            df_labels.to_csv(labels_csv, index=False)
            label_meta["label_column"] = label_col if label_col else ""
            
            quality_flags = []
            if str(dup_rows) != "Deferred (Large Dataset)" and dup_rows > 0: quality_flags.append("Duplicate Rows")
            if missing > 0: quality_flags.append("Missing Values")
            if infinite > 0: quality_flags.append("Infinite Values")
            if mixed_types: quality_flags.append("Mixed Data Types")
            if empty_cols > 0: quality_flags.append("Empty Columns")
            if constant_cols > 0: quality_flags.append("Constant Columns")
            if not quality_flags: quality_flags.append("All Clear")
            
            scores = get_informational_score(dup_rows, dup_cols, missing, infinite, True)
            
            meta = {
                "dataset_id": ds_id,
                "dataset_name": ds_name,
                "provenance": {
                    "source_name": item["source_dir"],
                    "source_directory": item["source_dir"],
                    "discovery_timestamp": datetime.now().isoformat(),
                    "original_filename": filename,
                    "copied_filename": filename,
                    "sha256": sha256,
                    "size_bytes": size_bytes,
                    "audit_version": VERSION
                },
                "rows": int(rows),
                "columns": int(cols),
                "representation": dataset_type,
                "label_metadata": label_meta,
                "encoding": encoding,
                "delimiter": delimiter,
                "qualified": "Pending",
                "parsing_statistics": {
                    "parsing_time_sec": round(parse_time, 2),
                    "hashing_time_sec": round(hash_time, 2),
                    "rows_per_sec": int(rows/parse_time) if parse_time > 0 else rows
                },
                "quality_score_informational": scores
            }
            
            with open(metadata_json, "w") as f_meta:
                json.dump(meta, f_meta, indent=2)
            all_metadata.append(meta)
            
            with open(integrity_md, "w") as f_int:
                f_int.write(f"# Integrity Report: {ds_id} ({ds_name})\n\n")
                f_int.write(f"**Dataset Qualification Framework Version {VERSION} | Phase A Foundation**\n")
                f_int.write(f"Generated: {datetime.now().isoformat()}\n\n")
                f_int.write("> No dataset contents were modified. All operations were performed in read-only mode.\n\n")
                f_int.write(f"- **Path**: `{path}`\n")
                f_int.write(f"- **SHA256**: `{sha256}`\n")
                f_int.write(f"- **File Size**: {size_bytes} bytes\n")
                f_int.write(f"- **Rows**: {rows:,}\n")
                f_int.write(f"- **Columns**: {cols}\n")
                f_int.write(f"- **Duplicate Rows**: {dup_rows}\n")
                f_int.write(f"- **Duplicate Columns**: {dup_cols}\n")
                f_int.write(f"- **Missing Values**: {missing:,}\n")
                f_int.write(f"- **Infinite Values**: {infinite:,}\n")
                f_int.write(f"\n### Quality Flags\n" + "\n".join([f"✓ {f}" for f in quality_flags]) + "\n")
                f_int.write("\n### Informational Quality Score\n| Category | Score |\n|---|---|\n")
                for k,v in scores.items():
                    f_int.write(f"| {k} | {v} |\n")
                
        except Exception as e:
            err = traceback.format_exc()
            log_failure(ds_id, str(e), "Parsing/Auditing")
            print(f"Error auditing {ds_id}: {e}")
            
            scores = get_informational_score(0, 0, 0, 0, False)
            with open(integrity_md, "w") as f_int:
                f_int.write(f"# Integrity Report: {ds_id} ({ds_name})\n\n")
                f_int.write(f"**Dataset Qualification Framework Version {VERSION} | Phase A Foundation**\n\n")
                f_int.write("> No dataset contents were modified. All operations were performed in read-only mode.\n\n")
                f_int.write(f"**Error reading dataset**: {e}\n")
                f_int.write("\n### Informational Quality Score\n| Category | Score |\n|---|---|\n")
                for k,v in scores.items():
                    f_int.write(f"| {k} | {v} |\n")

    with open(os.path.join(OUT_DIR, "dataset_index.json"), "w") as f_idx:
        json.dump(all_metadata, f_idx, indent=2)
    print("Generated dataset_index.json")

if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    open(FAILURE_LOG, 'a').close()
    
    inv = stage1_discovery()
    stage2_docs()
    stage3_and_4(inv)
    print(f"Phase A Foundation Version {VERSION} complete.")

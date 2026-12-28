import os
import json
import sys
import pandas as pd
import numpy as np
import traceback

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def normalize_column_name(col):
    return col.strip()

def process_file_integrity(file_path, feature_mapping, logger):
    logger.info(f"Integrity check for {os.path.basename(file_path)}")
    
    integrity_stats = {
        "file": os.path.basename(file_path),
        "total_rows": 0,
        "duplicate_rows": 0,
        "empty_flows": 0,
        "features": {},
        "failed": False
    }
    
    chunk_size = 100000
    seen_hashes = set()
    first_chunk = True
    
    try:
        for chunk in pd.read_csv(file_path, chunksize=chunk_size, on_bad_lines='skip', encoding='utf-8', engine='python'):
            
            # Align columns
            rename_dict = {}
            for raw_col in chunk.columns:
                norm_col = normalize_column_name(raw_col)
                if norm_col in feature_mapping:
                    rename_dict[raw_col] = feature_mapping[norm_col]
                else:
                    rename_dict[raw_col] = norm_col # fallback
            chunk.rename(columns=rename_dict, inplace=True)
            
            integrity_stats["total_rows"] += len(chunk)
            
            # 1. Duplicates (Row hashing)
            row_hashes = pd.util.hash_pandas_object(chunk, index=False)
            for h in row_hashes:
                if h in seen_hashes:
                    integrity_stats["duplicate_rows"] += 1
                else:
                    seen_hashes.add(h)
                    
            # 2. Empty Flows (Flows with 0 total packets)
            fwd_col = "Tot Fwd Pkts" if "Tot Fwd Pkts" in chunk.columns else "Total Fwd Packets" if "Total Fwd Packets" in chunk.columns else None
            bwd_col = "Tot Bwd Pkts" if "Tot Bwd Pkts" in chunk.columns else "Total Backward Packets" if "Total Backward Packets" in chunk.columns else None
            
            if fwd_col and bwd_col:
                # Need to coerce to numeric to avoid string comparison errors
                f_num = pd.to_numeric(chunk[fwd_col], errors='coerce')
                b_num = pd.to_numeric(chunk[bwd_col], errors='coerce')
                empty = chunk[(f_num == 0) & (b_num == 0)]
                integrity_stats["empty_flows"] += len(empty)
                
            # Initialize feature stats on first chunk
            if first_chunk:
                for col in chunk.columns:
                    # Ignore the label column for numeric checks
                    is_numeric = True
                    if col.lower() in ["label", "protocol", "timestamp", "flow_id", "src_ip", "dst_ip"]:
                        is_numeric = False
                    
                    integrity_stats["features"][col] = {
                        "nan_count": 0,
                        "inf_count": 0,
                        "negative_count": 0,
                        "zero_count": 0,
                        "type_errors": 0,
                        "is_numeric": is_numeric,
                        "min": float('inf'),
                        "max": float('-inf')
                    }
                first_chunk = False
            
            # 3. Feature-level integrity
            for col in chunk.columns:
                if col not in integrity_stats["features"]:
                    continue 
                    
                col_data = chunk[col]
                stats = integrity_stats["features"][col]
                
                # NaNs (String or Numeric)
                stats["nan_count"] += int(col_data.isna().sum())
                
                if stats["is_numeric"]:
                    try:
                        # Coerce to numeric (if a string snuck in, it becomes NaN)
                        # We compare the number of NaNs before and after to find type errors
                        before_nan = col_data.isna().sum()
                        col_data_num = pd.to_numeric(col_data, errors='coerce')
                        after_nan = col_data_num.isna().sum()
                        
                        type_errors = int(after_nan - before_nan)
                        if type_errors > 0:
                            stats["type_errors"] += type_errors
                            
                        # Infs
                        stats["inf_count"] += int(np.isinf(col_data_num).sum())
                        
                        # Valid data mask (not NaN, not Inf)
                        valid_mask = ~col_data_num.isna() & ~np.isinf(col_data_num)
                        valid_data = col_data_num[valid_mask]
                        
                        if len(valid_data) > 0:
                            # Negatives
                            stats["negative_count"] += int((valid_data < 0).sum())
                            
                            # Zeros
                            stats["zero_count"] += int((valid_data == 0).sum())
                            
                            # Min / Max for constant feature detection
                            c_min = float(valid_data.min())
                            c_max = float(valid_data.max())
                            if c_min < stats["min"]: stats["min"] = c_min
                            if c_max > stats["max"]: stats["max"] = c_max
                    except Exception as e:
                        logger.error(f"Error processing feature {col} in {file_path}: {e}")
                        stats["type_errors"] += 1
                        
    except Exception as e:
        logger.error(f"Error checking integrity for {file_path}: {traceback.format_exc()}")
        integrity_stats["failed"] = True
        
    # Post-process min/max to identify constant features
    for col, stats in integrity_stats["features"].items():
        if stats["is_numeric"]:
            if stats["min"] == stats["max"] and stats["min"] != float('inf'):
                stats["is_constant"] = True
            else:
                stats["is_constant"] = False
                
    return integrity_stats

def generate_integrity_report(all_stats, reports_dir):
    md_path = os.path.join(reports_dir, "Dataset_Integrity_Report.md")
    
    with open(md_path, 'w') as f:
        f.write("# Phase 2: Dataset Integrity Verification\n\n")
        f.write("*(Analysis performed using aligned canonical features from Phase 1.6)*\n\n")
        
        failed_files = [s['file'] for s in all_stats if s.get('failed', False)]
        if failed_files:
            f.write("## ⚠️ WARNING: Pipeline Failures ⚠️\n")
            f.write("The following datasets failed to process entirely. The statistics below are incomplete:\n")
            for ff in failed_files:
                f.write(f"- {ff}\n")
            f.write("\n")
            
        f.write("## 1. Global Flow Integrity\n")
        f.write("| File | Total Rows | Exact Duplicates | Empty Flows |\n")
        f.write("|---|---|---|---|\n")
        
        total_dups = 0
        total_rows = 0
        for s in all_stats:
            if s.get('failed', False):
                f.write(f"| **{s['file']} (FAILED)** | - | - | - |\n")
                continue
            f.write(f"| {s['file']} | {s['total_rows']} | {s['duplicate_rows']} | {s['empty_flows']} |\n")
            total_dups += s['duplicate_rows']
            total_rows += s['total_rows']
            
        if total_rows > 0:
            f.write(f"\n**Total Duplicates across dataset:** {total_dups} ({(total_dups/total_rows*100):.2f}% of {total_rows} flows)\n\n")
        
        f.write("## 2. Feature Defects\n")
        f.write("The following tables aggregate feature-level defects across all files.\n\n")
        
        # Aggregate feature defects globally
        global_features = {}
        for s in all_stats:
            if s.get('failed', False): continue
            for col, stats in s['features'].items():
                if col not in global_features:
                    global_features[col] = {
                        "nan_count": 0, "inf_count": 0, "negative_count": 0, "zero_count": 0, "type_errors": 0,
                        "files_present": 0, "constant_in_files": 0
                    }
                g = global_features[col]
                g["nan_count"] += stats["nan_count"]
                g["inf_count"] += stats.get("inf_count", 0)
                g["negative_count"] += stats.get("negative_count", 0)
                g["zero_count"] += stats.get("zero_count", 0)
                g["type_errors"] += stats.get("type_errors", 0)
                g["files_present"] += 1
                if stats.get("is_constant", False):
                    g["constant_in_files"] += 1
                    
        f.write("### Missing, Infinite, & Type Error Values (NaN/Inf)\n")
        f.write("| Canonical Feature | Total NaNs | Total Infs | Type Errors | % Invalid |\n")
        f.write("|---|---|---|---|---|\n")
        for col, g in global_features.items():
            if g["nan_count"] > 0 or g["inf_count"] > 0 or g["type_errors"] > 0:
                pct = ((g["nan_count"] + g["inf_count"] + g["type_errors"]) / total_rows) * 100 if total_rows > 0 else 0
                f.write(f"| **{col}** | {g['nan_count']} | {g['inf_count']} | {g['type_errors']} | {pct:.4f}% |\n")
                
        f.write("\n### Negative Values (Possible Logic Errors)\n")
        f.write("*(Usually, time durations and packet sizes cannot be negative)*\n\n")
        f.write("| Canonical Feature | Negative Values | % of Dataset |\n")
        f.write("|---|---|---|\n")
        for col, g in global_features.items():
            if g["negative_count"] > 0:
                pct = (g["negative_count"] / total_rows) * 100 if total_rows > 0 else 0
                f.write(f"| **{col}** | {g['negative_count']} | {pct:.4f}% |\n")
                
        f.write("\n### Constant Features (Zero Variance)\n")
        f.write("*(Features that have the exact same value for every single row in a file are useless for ML)*\n\n")
        f.write("| Canonical Feature | Files where Constant | % Zeros Globally |\n")
        f.write("|---|---|---|\n")
        for col, g in global_features.items():
            if g["constant_in_files"] > 0:
                pct_zero = (g["zero_count"] / total_rows) * 100 if total_rows > 0 else 0
                f.write(f"| **{col}** | {g['constant_in_files']} out of {g['files_present']} | {pct_zero:.2f}% |\n")
                
        f.write("\n## Phase 2 Summary & Recommendations\n")
        if failed_files:
            f.write("**⚠️ STATUS: INCOMPLETE ⚠️** - Pipeline failed on some datasets.\n")
        else:
            f.write("1. **Duplicates:** Datasets contain exact duplicate rows which will artificially inflate ML performance metrics (Data Leakage) if split incorrectly into train/test sets. **Action:** Duplicates must be dropped during preprocessing.\n")
            f.write("2. **Missing/Infs/Type Errors:** Found features with NaN/Inf values or strings where numbers were expected. **Action:** Rows containing these must be dropped or imputed.\n")
            f.write("3. **Negative Values:** Identifies negative time/lengths which are physically impossible in PCAPs. **Action:** These rows are corrupted and should be dropped.\n")
            f.write("4. **Constant Features:** Features with zero variance provide no discriminatory power to Isolation Forest or XGBoost. **Action:** Constant features should be dropped.\n")

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase2")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase2_integrity", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    mapping_path = os.path.join(base_dir, "reports", "phase1_6", "feature_mapping.json")
    
    if not os.path.exists(inventory_path) or not os.path.exists(mapping_path):
        logger.error("Phase 1 or Phase 1.6 metadata not found. Run previous phases.")
        return
        
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
        
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
        
    all_stats = []
    
    with AuditTimer(logger, "Phase 2: Dataset Integrity Verification"):
        for stat in inventory:
            file_path = stat['file_path']
            s = process_file_integrity(file_path, feature_mapping, logger)
            all_stats.append(s)
            
        json_out = os.path.join(reports_dir, "integrity_stats.json")
        with open(json_out, 'w') as f:
            json.dump(all_stats, f, indent=4)
            
        generate_integrity_report(all_stats, reports_dir)
        
    logger.info(f"Phase 2 complete. Reports saved to {reports_dir}")

if __name__ == "__main__":
    main()

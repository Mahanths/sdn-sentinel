import os
import glob
import json
import pandas as pd
import numpy as np
import traceback
import sys

# Ensure Python can find utils if run from a different directory
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def process_file(file_path, logger):
    logger.info(f"Processing {file_path}")
    
    file_stats = {
        "file_path": file_path,
        "dataset": "CICIDS2018" if "2018" in file_path else "CICIDS2017",
        "file_size_bytes": os.path.getsize(file_path),
        "num_rows": 0,
        "num_columns": 0,
        "column_names": [],
        "feature_count": 0,
        "labels": {},
        "missing_values": 0,
        "infinite_values": 0,
        "corrupted_rows": 0,
        "read_errors": 0,
        "warnings": []
    }
    
    try:
        # Use chunking to avoid OOM
        chunk_size = 100000
        first_chunk = True
        
        # We can try to infer label column name (usually 'Label' or 'label')
        label_col = None
        
        for chunk in pd.read_csv(file_path, chunksize=chunk_size, on_bad_lines='skip', encoding='utf-8', engine='python'):
            if first_chunk:
                file_stats["column_names"] = list(chunk.columns)
                file_stats["num_columns"] = len(chunk.columns)
                # Determine label column
                for col in chunk.columns:
                    if col.strip().lower() == 'label':
                        label_col = col
                        break
                file_stats["feature_count"] = file_stats["num_columns"] - (1 if label_col else 0)
                first_chunk = False
            
            file_stats["num_rows"] += len(chunk)
            
            # Count missing values
            file_stats["missing_values"] += int(chunk.isna().sum().sum())
            
            # Count infinite values (only in numeric columns)
            numeric_cols = chunk.select_dtypes(include=[np.number])
            file_stats["infinite_values"] += int(np.isinf(numeric_cols).sum().sum())
            
            # Count labels
            if label_col and label_col in chunk.columns:
                label_counts = chunk[label_col].value_counts().to_dict()
                for label, count in label_counts.items():
                    # clean up label string
                    lbl = str(label).strip()
                    file_stats["labels"][lbl] = file_stats["labels"].get(lbl, 0) + int(count)
                    
    except pd.errors.ParserError as e:
        logger.error(f"Parser error reading {file_path}: {e}")
        file_stats["read_errors"] += 1
        file_stats["warnings"].append(str(e))
    except Exception as e:
        logger.error(f"Error processing {file_path}: {traceback.format_exc()}")
        file_stats["read_errors"] += 1
        file_stats["warnings"].append(str(e))
        
    return file_stats

def generate_markdown_report(inventory, report_path):
    with open(report_path, 'w') as f:
        f.write("# Phase 1: Dataset Inventory Report\n\n")
        f.write("## Executive Summary\n")
        f.write(f"Total files processed: {len(inventory)}\n\n")
        
        f.write("## Dataset Table\n")
        f.write("| File | Dataset | Size (MB) | Rows | Cols | Missing | Infinite | Labels |\n")
        f.write("|---|---|---|---|---|---|---|---|\n")
        for stat in inventory:
            size_mb = stat['file_size_bytes'] / (1024 * 1024)
            labels_summary = ", ".join(stat['labels'].keys())
            if len(labels_summary) > 30:
                labels_summary = labels_summary[:27] + "..."
            f.write(f"| {os.path.basename(stat['file_path'])} | {stat['dataset']} | {size_mb:.2f} | {stat['num_rows']} | {stat['num_columns']} | {stat['missing_values']} | {stat['infinite_values']} | {labels_summary} |\n")
        
        f.write("\n## Label Summary (Aggregate)\n")
        aggregate_labels = {}
        for stat in inventory:
            for lbl, count in stat['labels'].items():
                aggregate_labels[lbl] = aggregate_labels.get(lbl, 0) + count
        
        f.write("| Label | Total Flows |\n")
        f.write("|---|---|\n")
        for lbl, count in sorted(aggregate_labels.items(), key=lambda x: x[1], reverse=True):
            f.write(f"| {lbl} | {count} |\n")
            
        f.write("\n## Files Requiring Investigation\n")
        for stat in inventory:
            if stat['missing_values'] > 0 or stat['infinite_values'] > 0 or stat['read_errors'] > 0 or stat['warnings']:
                f.write(f"- **{os.path.basename(stat['file_path'])}**\n")
                if stat['missing_values'] > 0: f.write(f"  - Missing Values: {stat['missing_values']}\n")
                if stat['infinite_values'] > 0: f.write(f"  - Infinite Values: {stat['infinite_values']}\n")
                if stat['read_errors'] > 0: f.write(f"  - Read Errors: {stat['read_errors']}\n")
                for w in stat['warnings']:
                    f.write(f"  - Warning: {w}\n")
        f.write("\n")

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase1")
    
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase1_inventory", log_dir)
    
    dataset_dir = "/home/mahanth-s/CICIDS2018_ML"
    csv_files = glob.glob(os.path.join(dataset_dir, "*.csv"))
    
    if not csv_files:
        logger.warning(f"No CSV files found in {dataset_dir}")
        return
        
    inventory = []
    
    with AuditTimer(logger, "Phase 1: Dataset Inventory") as t:
        for csv_file in csv_files:
            file_stats = process_file(csv_file, logger)
            inventory.append(file_stats)
            
    # Save outputs
    json_path = os.path.join(reports_dir, "dataset_inventory.json")
    with open(json_path, 'w') as f:
        json.dump(inventory, f, indent=4)
        
    csv_path = os.path.join(reports_dir, "dataset_inventory.csv")
    df = pd.DataFrame(inventory)
    df.drop(columns=['labels', 'column_names', 'warnings'], inplace=True, errors='ignore')
    df.to_csv(csv_path, index=False)
    
    md_path = os.path.join(reports_dir, "Dataset_Inventory_Report.md")
    generate_markdown_report(inventory, md_path)
    
    logger.info(f"Phase 1 complete. Reports saved to {reports_dir}")

if __name__ == "__main__":
    main()

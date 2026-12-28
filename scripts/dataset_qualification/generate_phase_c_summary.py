#!/usr/bin/env python3
import os
import json

OUT_DIR = "/home/mahanth-s/sdnproject/docs/dataset_qualification"
INDEX_PATH = os.path.join(OUT_DIR, "dataset_index.json")
REPORT_PATH = os.path.join(OUT_DIR, "phase_c_report.md")

def main():
    print("=== Generating Phase C Summary Report ===")
    
    if not os.path.exists(INDEX_PATH):
        print(f"Error: {INDEX_PATH} not found.")
        return
        
    with open(INDEX_PATH, 'r') as f:
        datasets = json.load(f)
        
    sem_data = []
    
    for ds in datasets:
        ds_name = ds["dataset_name"]
        ds_id = ds["dataset_id"]
        sem_path = os.path.join(OUT_DIR, ds_name, "semantic_validation.json")
        
        if os.path.exists(sem_path):
            with open(sem_path, 'r') as f:
                s_data = json.load(f)
                s_data["dataset_name"] = ds_name
                sem_data.append(s_data)
                
    if not sem_data:
        print("No semantic_validation.json files found. Run phase_c_semantics.py first.")
        return
        
    qualified = [d for d in sem_data if d["status"] == "Qualified"]
    prep = [d for d in sem_data if d["status"] == "Qualified with preprocessing"]
    rejected = [d for d in sem_data if d["status"] == "Rejected"]
    
    with open(REPORT_PATH, 'w') as f:
        f.write("# Phase C Execution Report (Semantic Validation)\n\n")
        f.write("> **Dataset Qualification Framework – Phase C**\n\n")
        
        f.write("## 1. Semantic Validation Summary\n")
        f.write(f"- **Qualified**: {len(qualified)} datasets\n")
        f.write(f"- **Qualified with preprocessing**: {len(prep)} datasets\n")
        f.write(f"- **Rejected**: {len(rejected)} datasets\n\n")
        
        f.write("## 2. Dataset Status Details\n")
        f.write("| Dataset ID | Name | Status | Confidence | Preprocessing Actions | Missing Features |\n")
        f.write("|---|---|---|---|---|---|\n")
        
        # Sort by confidence descending
        sem_data.sort(key=lambda x: x["confidence"], reverse=True)
        
        for s in sem_data:
            f.write(f"| {s['dataset_id']} | {s['dataset_name']} | {s['status']} | {s['confidence']}% | {s.get('preprocessing_actions_required', 0)} | {s.get('missing_features', 0)} |\n")
            
        f.write("\n## 3. Semantic Dimensions Breakdown\n")
        f.write("| Dataset ID | Semantic Conf | Unit Compat | Type Compat | Range Compat | Dist Compat |\n")
        f.write("|---|---|---|---|---|---|\n")
        for s in sem_data:
            dim = s.get("dimensions", {})
            f.write(f"| {s['dataset_id']} | {dim.get('Semantic', '-')} | {dim.get('Unit', '-')} | {dim.get('Type', '-')} | {dim.get('Range', '-')} | {dim.get('Distribution', '-')} |\n")
            
    print(f"Generated {REPORT_PATH}")

if __name__ == "__main__":
    main()

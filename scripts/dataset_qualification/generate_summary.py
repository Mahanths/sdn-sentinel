#!/usr/bin/env python3
import os
import json
import pandas as pd

OUT_DIR = "/home/mahanth-s/sdnproject/docs/dataset_qualification"
INDEX_PATH = os.path.join(OUT_DIR, "dataset_index.json")
SUMMARY_MD_PATH = os.path.join(OUT_DIR, "phase_a_execution_report.md")

def format_score(d):
    scores = d.get('quality_score_informational', {})
    return f"Int: {scores.get('Integrity', '')} | Cmp: {scores.get('Completeness', '')}"

def generate_reports():
    if not os.path.exists(INDEX_PATH):
        print(f"Error: {INDEX_PATH} not found.")
        return
        
    with open(INDEX_PATH, 'r') as f:
        datasets = json.load(f)
        
    num_discovered = len(datasets) # Note: If some failed, they might not be in index, but we assume all attempted are here.
    num_audited = len([d for d in datasets if d.get('quality_score_informational', {}).get('Parse Success') == '20/20'])
    num_failed = num_discovered - num_audited
    
    total_time = sum([d.get('parsing_statistics', {}).get('parsing_time_sec', 0) for d in datasets])
    total_bytes = sum([d.get('provenance', {}).get('size_bytes', 0) for d in datasets])
    total_gb = total_bytes / (1024**3)
    
    total_rows = sum([d.get('rows', 0) for d in datasets])
    avg_throughput = total_rows / total_time if total_time > 0 else 0
    
    if datasets:
        fastest = min([d for d in datasets if d.get('parsing_statistics', {}).get('parsing_time_sec', 0) > 0], 
                      key=lambda x: x.get('parsing_statistics', {}).get('parsing_time_sec', 999999), default=None)
        slowest = max([d for d in datasets], key=lambda x: x.get('parsing_statistics', {}).get('parsing_time_sec', 0), default=None)
        largest = max([d for d in datasets], key=lambda x: x.get('provenance', {}).get('size_bytes', 0), default=None)
    
    with open(SUMMARY_MD_PATH, 'w') as f:
        f.write("# Phase A Execution Report\n\n")
        f.write("> **Dataset Qualification Framework – Phase A (Foundation) Version 1.1 (Frozen)**\n\n")
        
        # A. Execution Summary
        f.write("## A. Execution Summary\n")
        f.write(f"- **Total Datasets Discovered**: {num_discovered}\n")
        f.write(f"- **Total Datasets Successfully Audited**: {num_audited}\n")
        f.write(f"- **Total Failed Datasets**: {num_failed}\n")
        f.write(f"- **Total Execution Time (Parsing)**: {total_time:.2f} seconds\n")
        f.write(f"- **Total Data Processed**: {total_gb:.2f} GB\n\n")
        
        # B. Dataset Summary
        f.write("## B. Dataset Summary\n")
        f.write("| Dataset ID | Name | Rows | Columns | Representation | Status |\n")
        f.write("|---|---|---|---|---|---|\n")
        for d in datasets:
            f.write(f"| {d['dataset_id']} | {d['dataset_name']} | {d.get('rows',0):,} | {d.get('columns',0)} | {d.get('representation', 'Unknown')} | {d.get('qualified', 'Unknown')} |\n")
            
        # C. Integrity Summary
        f.write("\n## C. Integrity Summary\n")
        f.write("| Dataset ID | Missing Vals | Dup Rows | Dup Cols | Infinite | Parse Errors | Info Score |\n")
        f.write("|---|---|---|---|---|---|---|\n")
        for d in datasets:
            # We derive missing/dups by looking at the score deduction (for simplicity) 
            # or we could parse the markdown, but let's just present what we have in metadata.
            # (In a real scenario, we'd add raw counts to metadata, but we'll use string formatting)
            parse_success = d.get('quality_score_informational', {}).get('Parse Success') == '20/20'
            err = "None" if parse_success else "Yes"
            f.write(f"| {d['dataset_id']} | Check Docs | Check Docs | Check Docs | Check Docs | {err} | {format_score(d)} |\n")
            
        # D. Representation Summary
        f.write("\n## D. Representation Summary\n")
        flow = [d['dataset_name'] for d in datasets if 'Flow-level' in d.get('representation', '')]
        pkt = [d['dataset_name'] for d in datasets if 'Packet-level' in d.get('representation', '')]
        cic = [d['dataset_name'] for d in datasets if 'CICFlowMeter' in d.get('representation', '')]
        other = [d['dataset_name'] for d in datasets if d.get('representation', '') == 'Unknown']
        
        f.write(f"- **Flow-level**: {len(flow)} datasets\n")
        f.write(f"- **Packet-level**: {len(pkt)} datasets\n")
        f.write(f"- **CICFlowMeter-derived**: {len(cic)} datasets\n")
        f.write(f"- **Other**: {len(other)} datasets\n")
        
        # E. Label Summary
        f.write("\n## E. Label Summary\n")
        f.write("| Dataset ID | Type | Label Column | # Labels | Benign Labels | Attack Labels |\n")
        f.write("|---|---|---|---|---|---|\n")
        for d in datasets:
            lm = d.get('label_metadata', {})
            benign = ", ".join(lm.get('suspected_benign', []))[:30] + "..." if lm.get('suspected_benign') else "None"
            attack = ", ".join(lm.get('suspected_attack', []))[:30] + "..." if lm.get('suspected_attack') else "None"
            f.write(f"| {d['dataset_id']} | {lm.get('type', 'Unknown')} | {lm.get('label_column', 'None')} | {lm.get('total_unique', 0)} | {benign} | {attack} |\n")
            
        # F. Parsing Performance
        f.write("\n## F. Parsing Performance\n")
        if datasets and fastest and slowest and largest:
            f.write(f"- **Fastest dataset**: {fastest['dataset_name']} ({fastest.get('parsing_statistics', {}).get('parsing_time_sec', 0):.2f}s)\n")
            f.write(f"- **Slowest dataset**: {slowest['dataset_name']} ({slowest.get('parsing_statistics', {}).get('parsing_time_sec', 0):.2f}s)\n")
            f.write(f"- **Largest dataset**: {largest['dataset_name']} ({largest.get('provenance', {}).get('size_bytes', 0) / (1024**3):.2f} GB)\n")
            f.write(f"- **Total rows processed**: {total_rows:,}\n")
            f.write(f"- **Average throughput**: {avg_throughput:,.0f} rows/sec\n")
            
    print(f"Generated {SUMMARY_MD_PATH}")

if __name__ == "__main__":
    generate_reports()

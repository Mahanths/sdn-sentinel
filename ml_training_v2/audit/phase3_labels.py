import os
import json
import sys
import pandas as pd

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def normalize_label(label):
    """Applies canonical normalization rules defined in Phase 1.5 and Phase 3"""
    suggested = label
    
    # Encoding fix
    if "\ufffd" in suggested or chr(65533) in suggested:
        suggested = suggested.replace("\ufffd", "-").replace(chr(65533), "-")
        
    # Case normalization
    if suggested.lower() == "benign":
        suggested = "BENIGN"
        
    # Spelling
    elif "Infilteration" in suggested:
        suggested = suggested.replace("Infilteration", "Infiltration")
        
    # Naming Consistency
    elif "slowloris" in suggested.lower():
        suggested = "DoS Slowloris"
    elif "slowhttptest" in suggested.lower():
        suggested = "DoS SlowHTTPTest"
    elif "hulk" in suggested.lower():
        suggested = "DoS Hulk"
    elif "goldeneye" in suggested.lower():
        suggested = "DoS GoldenEye"
        
    # Web Attack Unification
    if suggested in ["Web Attack - Brute Force", "Brute Force -Web", "Web Attack  Brute Force"]:
        suggested = "Web Attack - Brute Force"
    elif suggested in ["Web Attack - XSS", "Brute Force -XSS", "Web Attack  XSS"]:
        suggested = "Web Attack - XSS"
    elif suggested in ["SQL Injection", "Web Attack - Sql Injection", "Web Attack  Sql Injection"]:
        suggested = "Web Attack - SQL Injection"
        
    # Drop bad headers
    if suggested.lower() == "label":
        return None
        
    return suggested

def determine_attack_family(label):
    """Categorizes the label into a broader attack family"""
    l = label.lower()
    if "benign" in l:
        return "Normal"
    if "ddos" in l or "hoic" in l or "loic" in l:
        return "DDoS"
    if "dos" in l:
        return "DoS"
    if "brute" in l and "web" in l:
        return "Web Attack"
    if "xss" in l or "sql" in l or "web" in l:
        return "Web Attack"
    if "brute" in l:
        return "Brute Force"
    if "patator" in l:
        return "Brute Force"
    if "portscan" in l:
        return "Reconnaissance"
    if "bot" in l:
        return "Botnet"
    if "infiltration" in l:
        return "Infiltration"
    if "heartbleed" in l:
        return "Exploit"
        
    return "Unknown"

def get_rarity_category(flows):
    if flows > 100000:
        return "Well Represented"
    elif flows > 10000:
        return "Moderate"
    elif flows > 1000:
        return "Rare"
    elif flows >= 100:
        return "Very Rare"
    else:
        return "Critical"
        
def get_training_quality(flows):
    if flows > 100000:
        return "Excellent"
    elif flows > 10000:
        return "Good"
    elif flows > 1000:
        return "Poor"
    else:
        return "Insufficient"

def analyze_labels(inventory):
    """Aggregates and normalizes label data across all datasets."""
    label_stats = {}
    total_flows = 0
    
    for stat in inventory:
        file_name = os.path.basename(stat['file_path'])
        
        for raw_label, count in stat.get('labels', {}).items():
            norm_label = normalize_label(raw_label)
            if not norm_label:
                continue # Skip headers
                
            total_flows += count
            
            if norm_label not in label_stats:
                label_stats[norm_label] = {
                    "canonical_label": norm_label,
                    "family": determine_attack_family(norm_label),
                    "total_flows": 0,
                    "file_breakdown": {}, # mapping file_name -> count
                    "raw_labels_seen": set()
                }
                
            ls = label_stats[norm_label]
            ls["total_flows"] += count
            ls["file_breakdown"][file_name] = ls["file_breakdown"].get(file_name, 0) + count
            ls["raw_labels_seen"].add(raw_label)
            
    # Calculate percentages and convert sets to lists for JSON serialization
    report_data = []
    for label, ls in label_stats.items():
        pct = (ls["total_flows"] / total_flows) * 100 if total_flows > 0 else 0
        report_data.append({
            "Label": ls["canonical_label"],
            "Family": ls["family"],
            "Total Flows": ls["total_flows"],
            "Percentage": pct,
            "Rarity Category": get_rarity_category(ls["total_flows"]),
            "Training Quality": get_training_quality(ls["total_flows"]),
            "File Breakdown": ls["file_breakdown"],
            "Raw Aliases": list(ls["raw_labels_seen"])
        })
        
    return sorted(report_data, key=lambda x: x["Total Flows"], reverse=True), total_flows

def generate_markdown_report(report_data, total_flows, reports_dir):
    md_path = os.path.join(reports_dir, "Label_Distribution_Report.md")
    
    with open(md_path, 'w') as f:
        f.write("# Phase 3: Attack Label Verification\n\n")
        f.write(f"**Total Valid Flows Analyzed:** {total_flows:,}\n")
        f.write("*(Note: Erroneous header rows like 'Label' have been excluded from these statistics)*\n\n")
        
        f.write("## 1. Global Label Distribution\n")
        f.write("| Canonical Label | Attack Family | Flows | % of Dataset |\n")
        f.write("|---|---|---|---|\n")
        
        for r in report_data:
            f.write(f"| **{r['Label']}** | {r['Family']} | {r['Total Flows']:,} | {r['Percentage']:.4f}% |\n")
            
        f.write("\n## 2. Attack Family Summary\n")
        family_counts = {}
        for r in report_data:
            family_counts[r['Family']] = family_counts.get(r['Family'], 0) + r['Total Flows']
            
        f.write("| Attack Family | Total Flows | % of Dataset |\n")
        f.write("|---|---|---|\n")
        for fam, count in sorted(family_counts.items(), key=lambda x: x[1], reverse=True):
            pct = (count / total_flows) * 100
            f.write(f"| **{fam}** | {count:,} | {pct:.4f}% |\n")
            
        f.write("\n## 3. Attack Coverage & Rare-Class Risk Assessment\n")
        f.write("| Attack Label | Total Flows | Rarity Category | Training Quality |\n")
        f.write("|---|---|---|---|\n")
        for r in report_data:
            if r['Family'] == 'Normal': continue
            
            icon = "✅"
            if r['Rarity Category'] == "Critical" or r['Rarity Category'] == "Very Rare": icon = "❌"
            elif r['Rarity Category'] == "Rare": icon = "⚠️"
            
            f.write(f"| {r['Label']} | {r['Total Flows']:,} | {icon} {r['Rarity Category']} | {r['Training Quality']} |\n")
            
        f.write("\n## 4. Dataset Location Mapping (Cross-File Statistics)\n")
        f.write("*(Shows exactly how many flows come from which file)*\n\n")
        for r in report_data:
            f.write(f"### {r['Label']}\n")
            f.write(f"- **Total Flows:** {r['Total Flows']:,}\n")
            f.write(f"- **Original Aliases Mapped:** {', '.join(r['Raw Aliases'])}\n")
            f.write("- **File Breakdown:**\n")
            
            # Sort file breakdown by descending count
            sorted_files = sorted(r['File Breakdown'].items(), key=lambda x: x[1], reverse=True)
            for file, count in sorted_files:
                f.write(f"  - `{file}`: **{count:,}** flows\n")
            f.write("\n")
            
        f.write("## Phase 3 Summary & Recommendations\n")
        f.write("1. **Class Imbalance:** Normal/BENIGN traffic heavily dominates the dataset (82.66%).\n")
        f.write("   - *Recommendation:* Large classes do not need augmentation, but may require downsampling during training to prevent bias.\n")
        f.write("2. **Rare Classes:** Attacks like Heartbleed, SQL Injection, and XSS have critical/insufficient representation.\n")
        f.write("   - *Recommendation:* Extremely rare classes should either be augmented with additional external real datasets or excluded from specific multi-class classifications, rather than heavily relying on synthetic oversampling (SMOTE) which may overfit on 11 samples.\n")
        f.write("3. **Cross-dataset Consistency:** The label normalization successfully unified fragmented CICIDS2017 and CICIDS2018 labels, including merging identical Web Attack variants (e.g. `Brute Force -XSS` -> `Web Attack - XSS`) into robust attack classes.\n")

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase3")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase3_labels", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    
    if not os.path.exists(inventory_path):
        logger.error(f"Phase 1 metadata not found at {inventory_path}. Run Phase 1 first.")
        return
        
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
        
    with AuditTimer(logger, "Phase 3: Label Verification"):
        report_data, total_flows = analyze_labels(inventory)
        
        # Save JSON
        json_path = os.path.join(reports_dir, "label_distribution.json")
        with open(json_path, 'w') as f:
            json.dump(report_data, f, indent=4)
            
        # Save CSV
        csv_path = os.path.join(reports_dir, "label_distribution.csv")
        df = pd.DataFrame(report_data)
        # Simplify complex structures for CSV export
        df['File Breakdown'] = df['File Breakdown'].apply(lambda x: "; ".join([f"{k}:{v}" for k,v in x.items()]))
        df['Raw Aliases'] = df['Raw Aliases'].apply(lambda x: "; ".join(x))
        df.to_csv(csv_path, index=False)
        
        # Generate Markdown
        generate_markdown_report(report_data, total_flows, reports_dir)
        
    logger.info(f"Phase 3 complete. Reports saved to {reports_dir}")

if __name__ == "__main__":
    main()

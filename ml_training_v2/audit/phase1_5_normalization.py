import os
import json
import sys

# Ensure Python can find utils if run from a different directory
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def normalize_column_name(col):
    """Normalize column names by stripping whitespace and converting to standard format."""
    return col.strip()

def find_schema_inconsistencies(inventory):
    """Analyzes differences in columns across all datasets."""
    schema_counts = {}
    normalized_schemas = {}
    
    for stat in inventory:
        raw_cols = stat['column_names']
        norm_cols = tuple(normalize_column_name(c) for c in raw_cols)
        normalized_schemas[stat['file_path']] = norm_cols
        schema_counts[norm_cols] = schema_counts.get(norm_cols, 0) + 1
        
    reference_schema = max(schema_counts, key=schema_counts.get)
    reference_set = set(reference_schema)
    
    schema_report = []
    
    for stat in inventory:
        file_name = os.path.basename(stat['file_path'])
        norm_cols = normalized_schemas[stat['file_path']]
        file_set = set(norm_cols)
        
        missing = reference_set - file_set
        extra = file_set - reference_set
        
        order_issue = False
        if len(missing) == 0 and len(extra) == 0:
            if list(norm_cols) != list(reference_schema):
                order_issue = True
                
        schema_report.append({
            "File": file_name,
            "Columns": len(norm_cols),
            "Extra Columns": list(extra),
            "Missing Columns": list(missing),
            "Order Mismatch": order_issue
        })
        
    return schema_report, list(reference_schema)

def generate_label_mappings_and_encodings(inventory):
    """Identifies label inconsistencies, encoding issues, and suggests normalizations."""
    all_labels = set()
    for stat in inventory:
        all_labels.update(stat['labels'].keys())
        
    mappings = []
    encoding_issues = []
    
    for label in all_labels:
        suggested = label
        reason = ""
        has_encoding_issue = False
        
        # Detect true encoding issues (replacement characters)
        if "\ufffd" in label or chr(65533) in label:
            has_encoding_issue = True
            suggested = label.replace("\ufffd", "-").replace(chr(65533), "-")
            reason = "Encoding fix"
            
            # Find which file had this
            for stat in inventory:
                if label in stat['labels']:
                    # Only add once per bad label
                    if not any(e['Bad Label'] == label for e in encoding_issues):
                        encoding_issues.append({
                            "File": os.path.basename(stat['file_path']),
                            "Bad Label": label
                        })
        
        # Case normalization
        if suggested.lower() == "benign":
            if suggested != "BENIGN":
                suggested = "BENIGN"
                reason += " + Case normalization" if reason else "Case normalization"
            
        # Spelling
        elif "Infilteration" in suggested:
            suggested = suggested.replace("Infilteration", "Infiltration")
            reason += " + Spelling" if reason else "Spelling"
            
        # Naming Consistency
        elif "slowloris" in suggested.lower():
            suggested = "DoS Slowloris"
            reason += " + Naming consistency" if reason else "Naming consistency"
            
        elif "slowhttptest" in suggested.lower():
            suggested = "DoS SlowHTTPTest"
            reason += " + Naming consistency" if reason else "Naming consistency"
            
        elif "hulk" in suggested.lower():
            suggested = "DoS Hulk"
            reason += " + Naming consistency" if reason else "Naming consistency"
            
        elif "goldeneye" in suggested.lower():
            suggested = "DoS GoldenEye"
            reason += " + Naming consistency" if reason else "Naming consistency"
            
        if suggested != label:
            mappings.append({
                "Original Label": label,
                "Suggested Canonical Label": suggested,
                "Reason": reason
            })
            
    return mappings, encoding_issues

def check_headers(inventory):
    """Finds erroneous header rows."""
    header_issues = []
    
    for stat in inventory:
        file_name = os.path.basename(stat['file_path'])
        labels = stat['labels']
        
        # Header Check
        header_count = labels.get("Label", 0) + labels.get("label", 0)
        if header_count > 0:
            header_issues.append({
                "File": file_name,
                "Header Count": header_count
            })
                    
    return header_issues

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    
    # Phase 1.5 output dir
    reports_dir = os.path.join(base_dir, "reports", "phase1_5")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase1_5_normalization", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    
    if not os.path.exists(inventory_path):
        logger.error(f"Phase 1 metadata not found at {inventory_path}. Run Phase 1 first.")
        return
        
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
        
    with AuditTimer(logger, "Phase 1.5: Schema & Label Normalization"):
        schema_report, ref_schema = find_schema_inconsistencies(inventory)
        label_mappings, encoding_issues = generate_label_mappings_and_encodings(inventory)
        header_issues = check_headers(inventory)
        
        # Generate Markdown Report
        md_path = os.path.join(reports_dir, "Schema_Label_Normalization_Report.md")
        with open(md_path, 'w') as f:
            f.write("# Phase 1.5: Schema and Label Normalization Audit\n\n")
            
            f.write("## Schema Comparison\n")
            f.write("*(Reference schema chosen by majority vote)*\n\n")
            f.write("| File | Columns | Extra Columns | Missing Columns | Order Mismatch |\n")
            f.write("|---|---|---|---|---|\n")
            for rep in schema_report:
                extra = ", ".join(rep['Extra Columns']) if rep['Extra Columns'] else "None"
                missing = ", ".join(rep['Missing Columns']) if rep['Missing Columns'] else "None"
                f.write(f"| {rep['File']} | {rep['Columns']} | {extra} | {missing} | {rep['Order Mismatch']} |\n")
                
            f.write("\n## Label Normalization Candidates\n")
            f.write("| Original Label | Suggested Canonical Label | Reason |\n")
            f.write("|---|---|---|\n")
            for mapping in label_mappings:
                f.write(f"| {mapping['Original Label']} | {mapping['Suggested Canonical Label']} | {mapping['Reason']} |\n")
                
            f.write("\n## Encoding Audit\n")
            if not encoding_issues:
                f.write("*No encoding issues detected.*\n")
            else:
                f.write("| File | Problematic Label |\n")
                f.write("|---|---|\n")
                for issue in encoding_issues:
                    f.write(f"| {issue['File']} | {issue['Bad Label']} |\n")
                    
            f.write("\n## Header Validation (Erroneous 'Label' Rows)\n")
            if not header_issues:
                f.write("*No header contamination detected.*\n")
            else:
                f.write("| File | Suspected Header Rows |\n")
                f.write("|---|---|\n")
                for issue in header_issues:
                    f.write(f"| {issue['File']} | {issue['Header Count']} |\n")
            
            f.write("\n## Phase 1.5 Summary & Training Readiness\n")
            
            # Identify critical issues
            critical_issues = []
            if any(rep['Missing Columns'] or rep['Extra Columns'] for rep in schema_report):
                critical_issues.append("Schema mismatch across datasets (Severity: Critical)")
            if header_issues:
                critical_issues.append("Header contamination in data rows (Severity: Critical)")
            if encoding_issues:
                critical_issues.append("Encoding corruption in labels (Severity: High)")
            if any("Case normalization" in m['Reason'] or "Spelling" in m['Reason'] or "Naming consistency" in m['Reason'] for m in label_mappings):
                critical_issues.append("Label fragmentation due to casing/spelling (Severity: High)")
                
            f.write("### Reference Schema Identified\n")
            f.write(f"- Selected a reference schema of **{len(ref_schema)} columns**.\n\n")
            
            f.write("### Canonical Label Set Proposed\n")
            canonical_labels = set(m['Suggested Canonical Label'] for m in label_mappings)
            # Add labels that didn't need mapping
            all_original_labels = set()
            for stat in inventory: all_original_labels.update(stat['labels'].keys())
            unmapped_labels = all_original_labels - set(m['Original Label'] for m in label_mappings)
            canonical_labels.update(unmapped_labels)
            
            # Remove the known bad header 'Label' from canonical labels if present
            canonical_labels.discard("Label")
            canonical_labels.discard("label")
            canonical_labels.discard("-L-a-b-e-l-") # Just in case it was there before
            
            f.write("```\n")
            for cl in sorted(list(canonical_labels)):
                f.write(f"{cl}\n")
            f.write("```\n\n")
            
            f.write("### Critical Issues Discovered\n")
            for issue in critical_issues:
                f.write(f"- {issue}\n")
            
            f.write("\n### Training Status\n")
            f.write("**❌ Not ready for training**\n\n")
            f.write("Phase 1.5 validates that the dataset currently contains fatal inconsistencies. ")
            f.write("Do not proceed with model training until Phase 2 and subsequent phases confirm how these issues will be handled.\n")
                    
        logger.info(f"Phase 1.5 complete. Report saved to {md_path}")

if __name__ == "__main__":
    main()

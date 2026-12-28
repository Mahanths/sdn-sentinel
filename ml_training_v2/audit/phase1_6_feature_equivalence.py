import os
import json
import sys
import re

# Ensure Python can find utils if run from a different directory
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def normalize_column_name(col):
    return col.strip()

def standardize_feature_name(col):
    """
    Normalizes feature names to find semantic equivalences between CICIDS2017 and CICIDS2018.
    For example: 'Total Fwd Packets' and 'Tot Fwd Pkts' both map to 'tot_fwd_pkts'.
    """
    c = col.lower()
    
    # Common replacements to unify terminology
    replacements = {
        'total': 'tot',
        'length': 'len',
        'packets': 'pkts',
        'packet': 'pkt',
        'forward': 'fwd',
        'backward': 'bwd',
        'destination': 'dst',
        'source': 'src',
        'bytes': 'byts',
        'average': 'avg',
        'count': 'cnt',
        'variance': 'var',
        'standard deviation': 'std',
        'minimum': 'min',
        'maximum': 'max',
        'segment': 'seg',
        'size': 'size',
        'flag': 'flag',
        'of': '',
        'length.1': 'len', # sometimes duplicated in CICIDS2017
        '/s': '_s',
        '/bulk': '_bulk',
        '/b': '_b',
        'init_win_bytes_': 'init_win_byts_',
        'act_data_pkt_': 'act_data_pkt_',
        'min_seg_size_': 'min_seg_size_',
    }
    
    # Remove non-alphanumeric except spaces and underscores
    c = re.sub(r'[^a-z0-9\s_]', ' ', c)
    
    for old, new in replacements.items():
        c = re.sub(r'\b' + old + r'\b', new, c)
        
    # Collapse multiple spaces and underscores
    c = re.sub(r'[\s_]+', '_', c).strip('_')
    return c

def group_schemas(inventory):
    """Groups files by their schema signatures."""
    families = {}
    for stat in inventory:
        cols = tuple(normalize_column_name(c) for c in stat['column_names'])
        if cols not in families:
            families[cols] = []
        families[cols].append(os.path.basename(stat['file_path']))
    return families

def build_equivalence_map(families):
    """Maps equivalent columns across different schema families."""
    # Identify Family A (CICIDS2017 style) and Family B (CICIDS2018 style)
    # Typically Family A has ~79 columns and 'Total Fwd Packets'
    # Family B has ~80 columns and 'Tot Fwd Pkts'
    # Family C has ~84 columns and 'Src IP'
    
    # Create a master dictionary: { standardized_name: { 'canonical': name, 'variants': set() } }
    master_features = {}
    
    for cols, files in families.items():
        for col in cols:
            std = standardize_feature_name(col)
            if std not in master_features:
                master_features[std] = {'canonical': col, 'variants': set()}
            master_features[std]['variants'].add(col)
            
            # Prefer the CICIDS2018 style (often shorter/more standard) as canonical if multiple exist
            # For this audit, we will just use the first seen or the most common
            
    # Now build the equivalence report
    equivalence_report = []
    for std, data in master_features.items():
        variants = list(data['variants'])
        equivalence_report.append({
            "Semantic ID": std,
            "Variants": variants,
            "Canonical Name": variants[0] if variants else "Unknown" # Simple tiebreaker
        })
        
    # Find purely missing or extra by looking at which families contain which features
    family_features = []
    for i, (cols, files) in enumerate(families.items()):
        family_features.append({
            "id": f"Family {i+1}",
            "size": len(cols),
            "files": len(files),
            "example_file": files[0],
            "std_features": set(standardize_feature_name(c) for c in cols),
            "raw_features": cols
        })
        
    return equivalence_report, family_features

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase1_6")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase1_6_equivalence", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    if not os.path.exists(inventory_path):
        logger.error(f"Phase 1 metadata not found at {inventory_path}")
        return
        
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
        
    with AuditTimer(logger, "Phase 1.6: Feature Equivalence Audit"):
        families = group_schemas(inventory)
        equivalence_report, family_features = build_equivalence_map(families)
        
        md_path = os.path.join(reports_dir, "Feature_Equivalence_Report.md")
        with open(md_path, 'w') as f:
            f.write("# Phase 1.6: Feature Equivalence Audit\n\n")
            
            f.write("## Schema Families Detected\n")
            for f_info in family_features:
                f.write(f"### {f_info['id']} ({f_info['size']} columns)\n")
                f.write(f"- **Files:** {f_info['files']} files (e.g. `{f_info['example_file']}`)\n")
            
            # Compare the families
            if len(family_features) > 1:
                f.write("\n## Family Equivalence Comparison\n")
                f.write("*(Comparing the two largest families)*\n\n")
                
                # Sort by number of files to find the two major ones
                sorted_families = sorted(family_features, key=lambda x: x['files'], reverse=True)
                f1 = sorted_families[0]
                f2 = sorted_families[1]
                
                f.write(f"**{f1['id']}** vs **{f2['id']}**\n\n")
                
                common = f1['std_features'].intersection(f2['std_features'])
                only_f1 = f1['std_features'] - f2['std_features']
                only_f2 = f2['std_features'] - f1['std_features']
                
                f.write(f"- **Equivalent Features:** {len(common)}\n")
                f.write(f"- **Unique to {f1['id']}:** {len(only_f1)} ({', '.join(only_f1) if only_f1 else 'None'})\n")
                f.write(f"- **Unique to {f2['id']}:** {len(only_f2)} ({', '.join(only_f2) if only_f2 else 'None'})\n")
                
            f.write("\n## Canonical Feature Dictionary\n")
            f.write("| Semantic ID | Canonical Feature Name | Aliases Discovered |\n")
            f.write("|---|---|---|\n")
            
            # Save the dictionary as JSON for later phases
            feature_dict = {}
            for row in sorted(equivalence_report, key=lambda x: x['Semantic ID']):
                aliases = [v for v in row['Variants'] if v != row['Canonical Name']]
                alias_str = ", ".join(aliases) if aliases else "*None*"
                f.write(f"| `{row['Semantic ID']}` | **{row['Canonical Name']}** | {alias_str} |\n")
                
                for variant in row['Variants']:
                    feature_dict[variant] = row['Canonical Name']
                    
            json_path = os.path.join(reports_dir, "feature_mapping.json")
            with open(json_path, 'w') as f_json:
                json.dump(feature_dict, f_json, indent=4)
                
            f.write(f"\n*Feature mapping dictionary exported to `{json_path}` for use in subsequent phases.*\n")
            
        logger.info(f"Phase 1.6 complete. Report saved to {md_path}")

if __name__ == "__main__":
    main()

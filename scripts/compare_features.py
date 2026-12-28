import pandas as pd
import numpy as np
import re
import json
import logging
import sys

logging.basicConfig(level=logging.INFO, format='%(message)s')

def parse_last_trace():
    trace_pattern = re.compile(
        r'\[PIPELINE_TRACE\] ML Prediction -> flowId=(.*?), featuresExtracted=\[(.*?)\], class='
    )
    last_trace = None
    try:
        with open('/tmp/telemetry-service.log', 'r') as f:
            for line in f:
                match = trace_pattern.search(line)
                if match:
                    features_str = match.group(2)
                    last_trace = [float(x) for x in features_str.split(', ')]
        return last_trace
    except Exception as e:
        print(f"Error reading log: {e}")
        return None

def main():
    print("Loading training data to compute distributions...")
    try:
        import glob
        files = glob.glob('/home/mahanth-s/sdnproject_backup_2026-04-23_COMPLETE/sdnproject/zerotrust_framework/MachineLearningCVE/*.csv')
        df_list = []
        for f in files:
            print(f"Loading {f.split('/')[-1]}...")
            # Load sample to save time
            df_part = pd.read_csv(f, on_bad_lines='skip', nrows=50000)
            df_list.append(df_part)
        df = pd.concat(df_list, ignore_index=True)
    except Exception as e:
        print(f"Failed to load dataset: {e}")
        return

    with open('/home/mahanth-s/sdnproject/common-ml-core/src/main/resources/models/java_preprocessor_config.json', 'r') as f:
        config = json.load(f)
        feature_names = config['feature_list']

    # Clean up column names in DF
    df.columns = df.columns.str.strip()

    # Create mapping from Java feature names to DF feature names
    # They might differ slightly in whitespace or naming conventions
    name_map = {}
    for j_name in feature_names:
        matched = False
        for c_name in df.columns:
            # Simple matching heuristic
            if c_name.lower().replace(' ', '') == j_name.lower().replace(' ', '') or c_name.strip() == j_name.strip():
                name_map[j_name] = c_name
                matched = True
                break
        if not matched:
            name_map[j_name] = j_name

    attack_df = df[df['Label'] != 'BENIGN']
    benign_df = df[df['Label'] == 'BENIGN']

    runtime_features = parse_last_trace()
    if not runtime_features:
        print("No PIPELINE_TRACE found in /tmp/telemetry-service.log")
        print("Please run an attack (e.g. DoS SYN Flood) before running this script.")
        return

    if len(runtime_features) != len(feature_names):
        print(f"Mismatch! Expected {len(feature_names)} features, got {len(runtime_features)}")
        return

    print(f"\n{'Feature':<25} | {'Runtime Value':<15} | {'Att 5%':<10} | {'Att Median':<10} | {'Att 95%':<10}")
    print("-" * 80)

    for i, fname in enumerate(feature_names):
        rt_val = runtime_features[i]
        c_name = name_map.get(fname, fname)
        
        if c_name in df.columns:
            # Drop NaNs to calculate percentiles safely
            att_data = attack_df[c_name].dropna()
            if not att_data.empty:
                att_5 = np.percentile(att_data, 5)
                att_50 = np.percentile(att_data, 50)
                att_95 = np.percentile(att_data, 95)
                print(f"{fname[:24]:<25} | {rt_val:<15.4f} | {att_5:<10.4f} | {att_50:<10.4f} | {att_95:<10.4f}")
            else:
                print(f"{fname[:24]:<25} | {rt_val:<15.4f} | {'N/A':<10} | {'N/A':<10} | {'N/A':<10}")
        else:
            print(f"{fname[:24]:<25} | {rt_val:<15.4f} | {'N/A':<10} | {'N/A':<10} | {'N/A':<10}")

if __name__ == "__main__":
    main()

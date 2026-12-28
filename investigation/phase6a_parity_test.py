import json
import pandas as pd
import sys

def main():
    print("Running Automated Feature-Parity Test (Phase 6A)...")
    
    with open('/home/mahanth-s/sdnproject/ml_training_v2/preprocessor/feature_list_v3.json', 'r') as f:
        python_features = json.load(f)["features"]
        
    df = pd.read_csv('/tmp/java_features.csv')
    java_features = list(df.columns)[1:] # Skip FlowID
    
    if len(python_features) != len(java_features):
        print(f"FAILED: Python has {len(python_features)} features but Java extracted {len(java_features)}.")
        sys.exit(1)
        
    for i in range(len(python_features)):
        if python_features[i] != java_features[i]:
            print(f"FAILED at index {i}: Python expects '{python_features[i]}' but Java provided '{java_features[i]}'")
            sys.exit(1)
            
    print("SUCCESS: Java runtime features perfectly match Python feature_list_v3.json in both name and order!")
    
    print("\nFeature Extract:")
    for feat, val in zip(java_features[:5], df.iloc[0, 1:6]):
        print(f"  {feat}: {val}")
    print("  ...")
    print(f"  {java_features[-1]}: {df.iloc[0, -1]}")

if __name__ == "__main__":
    main()

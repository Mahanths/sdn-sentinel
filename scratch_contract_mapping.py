import json, re, pandas as pd

with open("models_v2/feature_list_v2.json") as f:
    model_features = json.load(f)

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)
    prep_features = prep_meta["feature_order"]

java_code = open("common-ml-core/src/main/java/org/sdnsentinel/ml/FeatureExtractor.java").read()
put_statements = re.findall(r'features\.put\("([^"]+)",\s*(.+?)\);', java_code)
java_map = {}
for key, expr in put_statements:
    java_map[key] = expr.strip()

print("| Model Feature (feature_list_v2.json) | Preprocessor Feature (metadata.json) | Historical CSV Column | Java FeatureExtractor Key | Java Calculation | Match Status |")
print("|--------------------------------------|--------------------------------------|-----------------------|---------------------------|------------------|--------------|")

# The historical CSV columns Feature01 to Feature40 correspond exactly to prep_features!
for i, (mod_feat, prep_feat) in enumerate(zip(model_features, prep_features)):
    csv_col = f"Feature{i+1:02d}"
    
    # Let's find what java key matches prep_feat or mod_feat
    java_keys = [k for k in java_map.keys() if k.lower() == prep_feat.lower() or k.lower() == mod_feat.lower()]
    
    if java_keys:
        java_key = java_keys[0] # Prefer the first exact match
        calc = java_map[java_key]
        status = "EXACT MATCH" if java_key == mod_feat == prep_feat else "ALIAS MATCH"
    else:
        # Check if there's any key that maps
        # Often CICIDS has slight variations. Let's list all keys to manually inspect if needed, or just report missing.
        java_key = "MISSING"
        calc = "MISSING"
        status = "MISSING"

    print(f"| {mod_feat} | {prep_feat} | {csv_col} | {java_key} | {calc} | {status} |")


import json

with open("ml_training_v2/preprocessor/preprocessing_metadata.json") as f:
    prep_meta = json.load(f)

print("Preprocessor features:", prep_meta["feature_order"][:5])

with open("models_v2/feature_list_v2.json") as f:
    model_feat = json.load(f)

print("Model V2 features:", model_feat[:5])

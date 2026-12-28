import pickle
import os

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
with open(os.path.join(base_dir, "models_v2", "xgboost_model_v2.pkl"), 'rb') as f:
    xgb_clf = pickle.load(f)

# Save the booster in binary format
xgb_clf.get_booster().save_model(os.path.join(base_dir, "models_v2", "xgboost_model_v2.bin"))
print("Exported BIN model")

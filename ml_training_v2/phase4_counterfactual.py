import json
import joblib
import numpy as np
import os

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
models_dir = os.path.join(base_dir, "models_v2")
output_dir = os.path.join(base_dir, "investigation", "phase4_counterfactual")
os.makedirs(output_dir, exist_ok=True)

with open(os.path.join(models_dir, "feature_list_v2.json"), 'r') as f:
    feature_list = json.load(f)

xgb_clf = joblib.load(os.path.join(models_dir, "xgboost_model_v2.pkl"))

actual_scaled = [
    0.45901639344262296, 0.0, 0.1638143905245179, 2.281354575969656, -0.6122973243919156,
    0.5217391304344585, 0.6962447976940187, 0.09886615465029738, 0.1648967191454203, 0.08888888888888889,
    0.0, 6.6363243943658246, -0.033155080213903745, 0.831351686912635, -0.06538461538461539,
    -0.7308139999610525, 0.181970529011559, -0.051787229446325946, 0.0, 0.0852272727272727,
    0.1773634285338291, 0.0, -0.007011135519642663, -0.2437921581877138, 0.0, -0.4072948328267477,
    0.03727984675850906, 0.0, -0.03405346027096302, -0.1118716073924526, 0.0, 1.4357506702275822,
    0.5652833777868319, 4.1560262043249185, 0.0, -0.7934492988425667, -0.4852941176470588,
    1.626908096132371, -0.1885245901639344, -0.5291191075301341
]
actual_anomaly_score = 0.5588 

iso_predicted_class = 1 if actual_anomaly_score > 0.5 else 0
print(f"1. Isolation Forest Only (Threshold 0.5): Class {iso_predicted_class}")

X_current = np.array(actual_scaled + [actual_anomaly_score]).reshape(1, -1)
p_current_attack = xgb_clf.predict_proba(X_current)[0][1]
pred_current = 1 if p_current_attack > 0.5 else 0
print(f"2. Current Ensemble: Class {pred_current}, P(Attack) = {p_current_attack:.6f}")

counterfactual_scaled = [0.0] * 40
X_cf = np.array(counterfactual_scaled + [actual_anomaly_score]).reshape(1, -1)
p_cf_attack = xgb_clf.predict_proba(X_cf)[0][1]
pred_cf = 1 if p_cf_attack > 0.5 else 0
print(f"3. Counterfactual Ensemble (Zeros + Anomaly Score): Class {pred_cf}, P(Attack) = {p_cf_attack:.6f}")

with open(os.path.join(output_dir, "counterfactual_results.txt"), "w") as f:
    f.write(f"1. Isolation Forest Only (Threshold 0.5): Class {iso_predicted_class}\n")
    f.write(f"2. Current Ensemble: Class {pred_current}, P(Attack) = {p_current_attack:.6f}\n")
    f.write(f"3. Counterfactual Ensemble (Zeros + Anomaly Score): Class {pred_cf}, P(Attack) = {p_cf_attack:.6f}\n")
print("Saved counterfactual results.")

import pandas as pd
import numpy as np
import pickle
import json
from pypmml import Model

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2/"
model_dir = base_dir + "models_v2/"

# Load 1000 test rows
df = pd.read_csv(base_dir + "test_1000.csv")
y_true = df['Label']
X = df.drop(columns=['Label'])

# ================================
# 1. PYTHON INFERENCE
# ================================
with open(f"{model_dir}scaler_v2.pkl", 'rb') as f:
    scaler = pickle.load(f)
with open(f"{model_dir}isolation_forest_v2.pkl", 'rb') as f:
    iso = pickle.load(f)
with open(f"{model_dir}xgboost_model_v2.pkl", 'rb') as f:
    xgb = pickle.load(f)

X_scaled = scaler.transform(X)
X_scaled_df = pd.DataFrame(X_scaled, columns=X.columns)

py_if_scores = iso.decision_function(X_scaled_df)
if_min = 0.31400548678981244
if_max = 0.7494057308160557
py_anomaly_norm = np.clip((py_if_scores - if_min) / (if_max - if_min), 0.0, 1.0)

X_scaled_df['anomaly_score'] = py_anomaly_norm
py_probs = xgb.predict_proba(X_scaled_df)
py_preds = np.argmax(py_probs, axis=1)

# ================================
# 2. JAVA INFERENCE (PyPMML)
# ================================
# NOTE: PyPMML literally instantiates the org.jpmml.evaluator.Evaluator in a JVM via Py4J.
iso_pmml = Model.load(model_dir + "isolation_forest_v2.pmml")
xgb_pmml = Model.load(model_dir + "xgboost_v2.pmml")

java_if_scores = []
java_anomaly_norms = []
java_probs_normal = []
java_probs_attack = []
java_preds = []

# Load scaler json to do exactly what Java does
with open(f"{model_dir}scaler_v2.json", 'r') as f:
    scaler_json = json.load(f)
mean = np.array(scaler_json['mean'])
scale = np.array(scaler_json['scale'])

for i in range(len(X)):
    row = X.iloc[i].values
    # Scaler
    scaled_row = (row - mean) / scale
    
    # IF evaluate
    iso_input = {f"x{j}": float(scaled_row[j]) for j in range(40)}
    try:
        iso_res = iso_pmml.predict(iso_input)
        if_score = float(iso_res.get('decisionFunction', 0.0))
    except Exception as e:
        print(f"PMML IF Evaluation Failed: {e}")
        break
        
    norm_if = max(0.0, min(1.0, (if_score - if_min) / (if_max - if_min)))
    
    # XGB evaluate
    xgb_input = iso_input.copy()
    xgb_input['anomaly_score'] = norm_if
    xgb_res = xgb_pmml.predict(xgb_input)
    
    java_if_scores.append(if_score)
    java_anomaly_norms.append(norm_if)
    prob_n = float(xgb_res.get('probability(0)', 0.0))
    prob_a = float(xgb_res.get('probability(1)', 0.0)) + float(xgb_res.get('probability(2)', 0.0)) + float(xgb_res.get('probability(3)', 0.0)) + float(xgb_res.get('probability(4)', 0.0))
    
    java_probs_normal.append(prob_n)
    java_probs_attack.append(prob_a)
    
    # Predict Label
    probs = [float(xgb_res.get(f'probability({k})', 0.0)) for k in range(5)]
    pred_idx = np.argmax(probs)
    java_preds.append("Benign" if pred_idx == 0 else "DoS/DDoS")

# ================================
# 3. COMPARE
# ================================
matches = 0
for i in range(len(X)):
    py_lbl = "Benign" if py_preds[i] == 0 else "DoS/DDoS"
    jv_lbl = str(java_preds[i])
    
    if py_lbl == jv_lbl:
        matches += 1
    elif i < 5:
        print(f"Mismatch at {i}: Py={py_lbl}, Jv={jv_lbl} | PyIF={py_if_scores[i]} JvIF={java_if_scores[i]}")

print(f"\n======================================")
print(f"Total rows evaluated: {len(X)}")
print(f"Python vs Java (PyPMML) Match: {matches}/{len(X)}")
print(f"======================================")

print("\nSample Row 0 comparison:")
print(f"Python IF Score: {py_if_scores[0]:.6f} | Java IF Score: {java_if_scores[0]:.6f}")
print(f"Python Anomaly Norm: {py_anomaly_norm[0]:.6f} | Java Anomaly Norm: {java_anomaly_norms[0]:.6f}")
print(f"Python Prob(Normal): {py_probs[0][0]:.6f} | Java Prob(Normal): {java_probs_normal[0]:.6f}")
print(f"Python Label: {'Benign' if py_preds[0]==0 else 'Attack'} | Java Label: {java_preds[0]}")

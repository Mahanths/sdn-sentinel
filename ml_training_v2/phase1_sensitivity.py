import json
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import os

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
models_dir = os.path.join(base_dir, "models_v2")
output_dir = os.path.join(base_dir, "investigation", "phase1_sensitivity")
os.makedirs(output_dir, exist_ok=True)

# 1. Load Preprocessing Config and Models
with open(os.path.join(models_dir, "feature_list_v2.json"), 'r') as f:
    feature_list = json.load(f)

xgb_clf = joblib.load(os.path.join(models_dir, "xgboost_model_v2.pkl"))

# The exact scaled features from our mininet_attack trace
scaled_features_trace = [
    0.45901639344262296, 0.0, 0.1638143905245179, 2.281354575969656, -0.6122973243919156,
    0.5217391304344585, 0.6962447976940187, 0.09886615465029738, 0.1648967191454203, 0.08888888888888889,
    0.0, 6.6363243943658246, -0.033155080213903745, 0.831351686912635, -0.06538461538461539,
    -0.7308139999610525, 0.181970529011559, -0.051787229446325946, 0.0, 0.0852272727272727,
    0.1773634285338291, 0.0, -0.007011135519642663, -0.2437921581877138, 0.0, -0.4072948328267477,
    0.03727984675850906, 0.0, -0.03405346027096302, -0.1118716073924526, 0.0, 1.4357506702275822,
    0.5652833777868319, 4.1560262043249185, 0.0, -0.7934492988425667, -0.4852941176470588,
    1.626908096132371, -0.1885245901639344, -0.5291191075301341
]

results = []

for anomaly_score in np.linspace(0.00, 1.00, 101):
    X = np.array(scaled_features_trace + [anomaly_score]).reshape(1, -1)
    
    # Predict probabilities (assuming Class 1 is Attack, Class 0 is Benign)
    # xgboost output probability: [P(Benign), P(Attack)]
    probs = xgb_clf.predict_proba(X)[0]
    p_benign = probs[0]
    p_attack = probs[1]
    predicted_class = 1 if p_attack > p_benign else 0
    decision_margin = p_attack - p_benign
    
    results.append({
        "Anomaly Score": round(anomaly_score, 2),
        "P(Attack)": p_attack,
        "P(Benign)": p_benign,
        "Predicted Class": predicted_class,
        "Decision Margin": decision_margin
    })

df = pd.DataFrame(results)
df.to_csv(os.path.join(output_dir, "sensitivity_analysis.csv"), index=False)

# Analytics
max_change = df["P(Attack)"].max() - df["P(Attack)"].min()
flip_score = df[df["Predicted Class"] == 1]["Anomaly Score"].min() if (df["Predicted Class"] == 1).any() else "None"

print(f"Maximum change in P(Attack): {max_change:.6f}")
print(f"Prediction flips to ATTACK at Anomaly Score: {flip_score}")

# Plotting
plt.figure(figsize=(10, 6))
plt.plot(df["Anomaly Score"], df["P(Attack)"], label="P(Attack)", color="red", linewidth=2)
plt.plot(df["Anomaly Score"], df["P(Benign)"], label="P(Benign)", color="blue", linewidth=2)
plt.axhline(0.5, color='gray', linestyle='--', label="Decision Threshold (0.5)")

plt.title("Sensitivity Analysis: XGBoost Prediction vs. Anomaly Score")
plt.xlabel("Anomaly Score (0.00 to 1.00)")
plt.ylabel("Probability")
plt.legend()
plt.grid(True)
plt.savefig(os.path.join(output_dir, "sensitivity_plot.png"))
print("Saved plot to", os.path.join(output_dir, "sensitivity_plot.png"))

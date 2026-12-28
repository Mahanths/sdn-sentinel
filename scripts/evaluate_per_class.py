import pandas as pd
import pickle
import numpy as np

DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Combined_Scored_v3.parquet"
MODEL = "/home/mahanth-s/sdnproject/data/models/XGBoost_v3.pkl"

print("Loading dataset...")
df = pd.read_parquet(DATASET)
print("Loading model...")
with open(MODEL, 'rb') as f:
    model = pickle.load(f)

# The original labels are in 'Label'
labels = df['Label'].values
# Features are everything except 'Label'
X = df.drop(columns=['Label']).values

print("Running predictions...")
preds = model.predict(X)

df['Prediction'] = preds

# Now calculate FNR per attack type, and FPR for BENIGN
results = []
for label in df['Label'].unique():
    subset = df[df['Label'] == label]
    total = len(subset)
    if label == 'BENIGN':
        # False Positive means predicted 1 (ATTACK) but is actually BENIGN
        fp = len(subset[subset['Prediction'] == 1])
        fpr = fp / total if total > 0 else 0
        results.append({"Attack Type": label, "Total": total, "FPR/FNR": f"FPR: {fpr*100:.2f}%"})
    else:
        # False Negative means predicted 0 (BENIGN) but is actually ATTACK
        fn = len(subset[subset['Prediction'] == 0])
        fnr = fn / total if total > 0 else 0
        results.append({"Attack Type": label, "Total": total, "FPR/FNR": f"FNR: {fnr*100:.2f}%"})

print("\n--- EXACT REAL RESULTS ---")
for r in results:
    print(f"{r['Attack Type']}: Total={r['Total']}, {r['FPR/FNR']}")

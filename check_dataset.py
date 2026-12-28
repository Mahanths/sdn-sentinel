import pandas as pd
import glob

files = glob.glob("/home/mahanth-s/sdnproject/data/**/*.csv", recursive=True)
if not files:
    files = glob.glob("/home/mahanth-s/sdnproject/**/*.csv", recursive=True)

# Find a dataset with DoS or SYN
target_file = None
for f in files:
    if "cic" in f.lower() and "dataset" in f.lower() and not f.endswith("columns.csv") and not f.endswith("label_summary.csv"):
        target_file = f
        break

if target_file:
    print(f"Reading {target_file}...")
    df = pd.read_csv(target_file, nrows=10000)
    print("Columns:", df.columns.tolist()[:5])
    # check for labels
    label_col = [c for c in df.columns if "Label" in c or "label" in c][0]
    syn_attacks = df[df[label_col].astype(str).str.contains("SYN", case=False, na=False)]
    if len(syn_attacks) > 0:
        print("Found SYN attacks!")
        print(syn_attacks[['Flow Duration', 'Tot Fwd Pkts', 'Fwd Pkt Len Mean', 'Flow Pkts/s', 'Fwd Header Len', label_col]].head())
    else:
        print("No SYN attacks in this chunk. Label counts:")
        print(df[label_col].value_counts())
else:
    print("No dataset files found.")

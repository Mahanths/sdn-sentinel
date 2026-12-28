import pandas as pd
import numpy as np

file_path = "/home/mahanth-s/CICIDS2018_ML/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
print(f"Reading {file_path}...")
# Read first 100k rows to find attacks
df = pd.read_csv(file_path, nrows=500000)
# Strip column names
df.columns = df.columns.str.strip()

label_col = 'Label'
print("Labels found:", df[label_col].value_counts())

# Filter attacks
attacks = df[df[label_col] != 'BENIGN']
if len(attacks) > 0:
    print(f"\nFound {len(attacks)} attack samples.")
    cols_to_check = [
        'Flow Duration', 
        'Total Fwd Packets',
        'Total Backward Packets',
        'Total Length of Fwd Packets',
        'Fwd Packet Length Mean', 
        'Flow Bytes/s',
        'Flow Packets/s',
        'Fwd IAT Mean',
        'Flow IAT Mean',
        'Fwd Header Length'
    ]
    # Check which columns exist
    cols = [c for c in cols_to_check if c in df.columns]
    
    print("\nMean feature values for ATTACK:")
    print(attacks[cols].mean())
    
    print("\nMax feature values for ATTACK:")
    print(attacks[cols].max())
    
    print("\nMin feature values for ATTACK:")
    print(attacks[cols].min())

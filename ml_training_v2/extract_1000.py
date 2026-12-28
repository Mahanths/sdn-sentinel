import pandas as pd
import json

base_dir = "/home/mahanth-s/sdnproject/ml_training_v2/"
with open(f"{base_dir}models_v2/feature_list_v2.json", 'r') as f:
    features = json.load(f)[:40]

feature_aliases = {
    'Total Fwd Packets': 'Tot Fwd Pkts',
    'Total Backward Packets': 'Tot Bwd Pkts',
    'Total Length of Fwd Packets': 'TotLen Fwd Pkts',
    'Total Length of Bwd Packets': 'TotLen Bwd Pkts',
    'Fwd Packet Length Max': 'Fwd Pkt Len Max',
    'Fwd Packet Length Min': 'Fwd Pkt Len Min',
    'Fwd Packet Length Mean': 'Fwd Pkt Len Mean',
    'Fwd Packet Length Std': 'Fwd Pkt Len Std',
    'Bwd Packet Length Max': 'Bwd Pkt Len Max',
    'Bwd Packet Length Min': 'Bwd Pkt Len Min',
    'Bwd Packet Length Mean': 'Bwd Pkt Len Mean',
    'Bwd Packet Length Std': 'Bwd Pkt Len Std',
    'Fwd IAT Total': 'Fwd IAT Tot',
    'Bwd IAT Total': 'Bwd IAT Tot',
    'Flow Bytes/s': 'Flow Byts/s',
    'Flow Packets/s': 'Flow Pkts/s',
    'Fwd Packets/s': 'Fwd Pkts/s',
    'Bwd Packets/s': 'Bwd Pkts/s',
    'Min Packet Length': 'Pkt Len Min',
    'Max Packet Length': 'Pkt Len Max',
    'Packet Length Mean': 'Pkt Len Mean',
    'Packet Length Std': 'Pkt Len Std',
    'Fwd Header Length': 'Fwd Header Len',
    'Bwd Header Length': 'Bwd Header Len'
}

df = pd.read_csv('/home/mahanth-s/CICIDS2018_ML/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv', nrows=1000)

df.columns = [str(col).strip() for col in df.columns]
df = df.rename(columns=feature_aliases)

# keep only the features we need
df_extracted = df[features].copy()
df_extracted['Label'] = df['Label'].copy()

df_extracted.to_csv(f"{base_dir}test_1000.csv", index=False)
print("Saved 1000 rows to test_1000.csv")

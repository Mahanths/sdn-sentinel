import pandas as pd
import hashlib

df_test = pd.read_csv("ml_training_v2/test_1000.csv")
df_benign = pd.read_csv("runtime_dataset/csv/benign_session.csv")
df_attack = pd.read_csv("runtime_dataset/csv/attack_session.csv")

def get_row_hash(row):
    return hashlib.md5(str(row.values).encode()).hexdigest()

test_hashes = set(df_test.apply(get_row_hash, axis=1))
benign_hashes = set(df_benign.apply(get_row_hash, axis=1))
attack_hashes = set(df_attack.apply(get_row_hash, axis=1))

print(f"Test Hashes: {len(test_hashes)}")
print(f"Overlap with Benign: {len(test_hashes.intersection(benign_hashes))}")
print(f"Overlap with Attack: {len(test_hashes.intersection(attack_hashes))}")

# Since test_1000.csv and runtime_dataset might have different columns, let's just check the first 10 columns of test_1000
# Wait, test_1000.csv only has ML features, while runtime has FlowID etc.
# We will check if the first 40 features match exactly.

# Find overlapping features
common_cols = [c for c in df_test.columns if c in df_benign.columns]
print(f"Common columns: {common_cols}")


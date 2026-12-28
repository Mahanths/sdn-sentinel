import os, hashlib, csv
from datetime import datetime

files = [
    "/home/mahanth-s/sdnproject/runtime_dataset/csv/benign_session.csv",
    "/home/mahanth-s/sdnproject/runtime_dataset/csv/attack_session.csv",
    "/home/mahanth-s/sdnproject/data/dataset_v3/master_benign_clean.csv",
    "/home/mahanth-s/sdnproject/data/dataset_v3/master_benign_raw.csv"
]

for filepath in files:
    if not os.path.exists(filepath):
        print(f"NOT FOUND: {filepath}")
        continue
    
    st = os.stat(filepath)
    size_mb = st.st_size / (1024*1024)
    mtime = datetime.fromtimestamp(st.st_mtime).isoformat()
    
    # Calculate SHA256
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    hash_str = sha256.hexdigest()
    
    # Read headers and row count
    row_count = 0
    header = []
    has_labels = False
    
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            pass
            
        for _ in reader:
            row_count += 1
            
    col_count = len(header)
    label_cols = [c for c in header if 'label' in c.lower() or 'attack' in c.lower()]
    
    print("-" * 60)
    print(f"Path      : {filepath}")
    print(f"Size      : {size_mb:.2f} MB")
    print(f"Rows      : {row_count}")
    print(f"Columns   : {col_count}")
    print(f"Modified  : {mtime}")
    print(f"SHA-256   : {hash_str}")
    print(f"Label Cols: {label_cols}")
    print(f"Headers   : {header[:10]} ... {header[-5:]}")


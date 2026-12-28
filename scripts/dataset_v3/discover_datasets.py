#!/usr/bin/env python3
import os
import hashlib
import csv
import time
import datetime
from pathlib import Path

# Target directories to scan
MASTER_DIRS = [
    "/home/mahanth-s/CICIDS2018",
    "/home/mahanth-s/CICIDS2018_ML",
    "/home/mahanth-s/datasets"
]

OUTPUT_MANIFEST = "/home/mahanth-s/sdnproject/data/reports/dataset_manifest.md"

def get_file_hash(filepath, blocksize=65536):
    hasher = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            buf = f.read(blocksize)
            while len(buf) > 0:
                hasher.update(buf)
                buf = f.read(blocksize)
        return hasher.hexdigest()
    except Exception as e:
        return f"ERROR: {e}"

def detect_csv_properties(filepath):
    delimiter = ','
    encoding = 'utf-8'
    cols = 0
    # Try different encodings
    for enc in ['utf-8', 'latin-1', 'cp1252']:
        try:
            with open(filepath, 'r', encoding=enc) as f:
                first_line = f.readline()
                if first_line:
                    encoding = enc
                    if ';' in first_line and ',' not in first_line:
                        delimiter = ';'
                    elif '\t' in first_line and ',' not in first_line:
                        delimiter = '\t'
                    
                    # Count columns
                    cols = len(first_line.split(delimiter))
                break
        except UnicodeDecodeError:
            continue
        except Exception:
            break
            
    return delimiter, encoding, cols

def estimate_row_count(filepath, encoding='utf-8'):
    # Fast row count estimation using chunks
    def blocks(files, size=65536):
        while True:
            b = files.read(size)
            if not b: break
            yield b

    try:
        with open(filepath, "r", encoding=encoding, errors='ignore') as f:
            return sum(bl.count("\n") for bl in blocks(f))
    except Exception:
        return -1

def main():
    print("Starting Dataset Discovery (Phase 0)...")
    
    manifest_entries = []
    
    for d in MASTER_DIRS:
        if not os.path.exists(d):
            print(f"Warning: Directory {d} does not exist.")
            continue
            
        print(f"Scanning {d}...")
        for root, _, files in os.walk(d):
            for file in files:
                if not file.endswith('.csv'):
                    continue
                
                filepath = os.path.join(root, file)
                stat = os.stat(filepath)
                size_mb = stat.st_size / (1024 * 1024)
                
                print(f"  Analyzing {file} ({size_mb:.2f} MB)...")
                
                mod_time = datetime.datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
                file_hash = get_file_hash(filepath)
                delim, enc, cols = detect_csv_properties(filepath)
                rows = estimate_row_count(filepath, encoding=enc)
                
                manifest_entries.append({
                    "Absolute Path": filepath,
                    "Filename": file,
                    "Size (MB)": f"{size_mb:.2f}",
                    "SHA-256": file_hash,
                    "Modified": mod_time,
                    "Delimiter": repr(delim),
                    "Encoding": enc,
                    "Estimated Rows": rows,
                    "Columns": cols
                })
    
    # Write to Markdown
    os.makedirs(os.path.dirname(OUTPUT_MANIFEST), exist_ok=True)
    with open(OUTPUT_MANIFEST, "w") as f:
        f.write("# Dataset Master Manifest (Phase 0)\n\n")
        f.write(f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        if not manifest_entries:
            f.write("No CSV datasets found.\n")
            return
            
        # Write table header
        headers = list(manifest_entries[0].keys())
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("|" + "|".join(["---"] * len(headers)) + "|\n")
        
        for entry in manifest_entries:
            row = [str(entry[h]) for h in headers]
            f.write("| " + " | ".join(row) + " |\n")
            
    print(f"\nManifest generated successfully at: {OUTPUT_MANIFEST}")
    print(f"Total datasets discovered: {len(manifest_entries)}")

if __name__ == "__main__":
    main()

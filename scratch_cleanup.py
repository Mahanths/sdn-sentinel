import sqlite3
import json
import subprocess
import os

mac = "50:d4:f7:72:be:cd"
ip = "10.10.10.254"

# 3. Clean sqlite DB
print("Cleaning SQLite Database...")
db_path = "/home/mahanth-s/sdnproject/sdnsentinel.db"
if os.path.exists(db_path):
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    try:
        c.execute("DELETE FROM hosts WHERE mac = ? OR ip = ?", (mac, ip))
        c.execute("DELETE FROM alerts WHERE mac = ?", (mac,))
        c.execute("DELETE FROM policies WHERE mac = ? OR ip = ?", (mac, ip))
        c.execute("DELETE FROM trust_score_history WHERE mac = ?", (mac,))
        c.execute("DELETE FROM flows WHERE src_mac = ? OR src_ip = ?", (mac, ip))
    except Exception as e:
        print(f"Error cleaning DB: {e}")
    conn.commit()
    conn.close()

# 4. Clean enforcement_journal.json
print("Cleaning enforcement journal...")
journal_path = "/home/mahanth-s/sdnproject/enforcement_journal.json"
if os.path.exists(journal_path):
    with open(journal_path, "r") as f:
        try:
            data = json.load(f)
        except:
            data = []
    data = [entry for entry in data if entry.get("mac", "").lower() != mac and entry.get("ip") != ip]
    with open(journal_path, "w") as f:
        json.dump(data, f, indent=4)
        
print("Cleanup complete.")

import sqlite3
import requests
import json
import sys

# MACs to investigate
MACS = [
    "EA:56:04:C1:31:3B",
    "6E:8C:20:2A:6F:11",
    "50:D4:F7:72:BE:CD",
    "62:5C:DE:72:B6:73",
    "08:BF:B8:DA:A5:E3",
    "2A:FD:34:F4:0D:EC",
    "AA:BB:CC:DD:EE:11",
    "invalid_mac"
]

print("==================================================")
print("A - EFFECTIVE POLICY FORENSIC TRACE")
print("==================================================")

def query_backend():
    try:
        resp = requests.get("http://localhost:5000/hosts", timeout=2)
        return resp.json()
    except Exception as e:
        print(f"Failed to query backend: {e}")
        return []

def query_onos(mac):
    try:
        resp = requests.get(f"http://127.0.0.1:8181/onos/sdnsentinel/hosts/{mac}/None", auth=('onos', 'rocks'), timeout=2)
        if resp.status_code == 200:
            return resp.json()
    except Exception as e:
        pass
    return None

def query_sqlite(mac):
    try:
        conn = sqlite3.connect('/home/mahanth-s/sdnproject/sdnsentinel.db')
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM endpoints WHERE LOWER(mac) = LOWER(?)", (mac,))
        row = c.fetchone()
        conn.close()
        return dict(row) if row else None
    except Exception as e:
        print(f"SQLite error: {e}")
        return None

backend_hosts = query_backend()
backend_map = {h.get('mac', '').lower(): h for h in backend_hosts}

for mac in MACS:
    print(f"\n--- Investigating MAC: {mac} ---")
    
    # 1. ONOS Record
    onos_record = query_onos(mac)
    if onos_record:
        print(f"ONOS: Found (trust={onos_record.get('trustScore')}, policy={onos_record.get('assignedPolicyId')}, state={onos_record.get('state')})")
    else:
        print("ONOS: NOT FOUND")
        
    # 2. SQLite Record
    db_record = query_sqlite(mac)
    if db_record:
        print(f"SQLITE: Found (trust={db_record.get('trust_score')}, manual_action={db_record.get('manual_action')}, policy={db_record.get('policy')})")
    else:
        print("SQLITE: NOT FOUND")
        
    # 3. Backend / Dashboard Record
    be_record = backend_map.get(mac.lower())
    if be_record:
        print(f"BACKEND: Found (trust={be_record.get('trust_score')}, policy={be_record.get('policy')}, manual_action={be_record.get('manual_action')}, effective_action={be_record.get('effective_action')}, enforcement={be_record.get('enforcement_status')}, verified={be_record.get('is_verified')})")
    else:
        print("BACKEND: NOT FOUND")

print("\n")

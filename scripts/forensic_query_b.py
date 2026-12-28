import sqlite3
import requests

MACS = [
    "2A:FD:34:F4:0D:EC",
    "AA:BB:CC:DD:EE:11",
    "invalid_mac"
]

print("==================================================")
print("B - STALE/FAKE HOST FORENSICS")
print("==================================================")

try:
    hosts_resp = requests.get("http://127.0.0.1:8181/onos/v1/hosts", auth=('onos', 'rocks')).json()
    onos_v1_hosts = [h['mac'] for h in hosts_resp.get('hosts', [])]
except:
    onos_v1_hosts = []

try:
    flows_resp = requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=('onos', 'rocks')).json()
    onos_v1_flows = flows_resp.get('flows', [])
except:
    onos_v1_flows = []

try:
    meters_resp = requests.get("http://127.0.0.1:8181/onos/v1/meters", auth=('onos', 'rocks')).json()
    onos_v1_meters = meters_resp.get('meters', [])
except:
    onos_v1_meters = []

try:
    backend_hosts = requests.get("http://127.0.0.1:5000/hosts").json()
    backend_map = {h.get('mac', '').lower(): h for h in backend_hosts}
except:
    backend_map = {}

conn = sqlite3.connect('/home/mahanth-s/sdnproject/sdnsentinel.db')
conn.row_factory = sqlite3.Row
c = conn.cursor()

for mac in MACS:
    print(f"\nHOST: {mac}")
    print(f"ONOS: {'Yes' if mac in onos_v1_hosts else 'No'}")
    
    # 2. SecurityStore
    sec_resp = requests.get(f"http://127.0.0.1:8181/onos/sdnsentinel/hosts/{mac}/None", auth=('onos', 'rocks'))
    print(f"SECURITY STORE: {'Yes' if sec_resp.status_code == 200 else 'No'}")
    
    # 3. Backend
    print(f"BACKEND: {'Yes' if mac.lower() in backend_map else 'No'}")
    
    # 4. SQLite
    c.execute("SELECT * FROM endpoints WHERE LOWER(mac) = LOWER(?)", (mac,))
    row = c.fetchone()
    print(f"SQLITE: {'Yes' if row else 'No'}")
    
    # 5. Active enforcement
    print(f"ACTIVE ENFORCEMENT: {'Yes' if mac.lower() in backend_map and backend_map[mac.lower()].get('enforcement_status') else 'No'}")
    
    # 6. Reconciliation (check logs or just state it's pending log check)
    print(f"RECONCILIATION: Check logs")
    
    # 8. OVS FLOWS (from ONOS perspective)
    mac_flows = [f for f in onos_v1_flows if 'selector' in f and any(c.get('mac') == mac for c in f['selector'].get('criteria', []))]
    print(f"OVS FLOWS: {len(mac_flows)}")
    
    # 9. OVS METERS (from ONOS perspective - harder to map to MAC, but we can check if it's there)
    print(f"OVS METERS: (Cannot map MAC directly from REST, assuming 0 if flows=0)")

conn.close()

import requests
import json
import time
import sqlite3

MAC = "00:CC:DD:EE:FF:06"
IP = "10.10.10.6"
PORT = 5002

# Wait for server to start
print("Waiting for API server...")

print("1. Enroll Device")
try:
    requests.post(f"http://127.0.0.1:{PORT}/enroll-device", json={
        "mac": MAC, "ip": IP, "hostname": "test-host", "device_type": "unknown", "vlan": 10
    })
except Exception as e:
    print("Enroll error:", e)

time.sleep(1)

print("2. Enforce ISOLATE")
try:
    resp = requests.post(f"http://127.0.0.1:{PORT}/api/action", json={"target": MAC, "action": "isolate"})
    print("Response:", resp.status_code, resp.text)
except Exception as e:
    print("Enforce error:", e)

time.sleep(5)

print("3. Check ONOS Flows")
try:
    flows = requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=("onos", "rocks")).json().get("flows", [])
    mac_flows = [f for f in flows if MAC in str(f).upper() or MAC.lower() in str(f).lower()]
    print(f"ONOS has {len(mac_flows)} flows for {MAC}")
    for i, f in enumerate(mac_flows):
        print(f"Flow {i}: {json.dumps(f)}")
except Exception as e:
    print("Failed to query ONOS:", e)

print("4. Enforcement History")
try:
    conn = sqlite3.connect("sdnsentinel.db")
    c = conn.cursor()
    c.execute("SELECT tx_id, action, status, details FROM enforcement_history WHERE mac=?", (MAC.lower(),))
    rows = c.fetchall()
    for r in rows:
        print(r)
except Exception as e:
    print("DB error:", e)

import requests
import json

try:
    resp = requests.get("http://localhost:5000/hosts", timeout=5)
    with open("test_hosts_out.txt", "w") as f:
        f.write(f"Status Code: {resp.status_code}\n")
        data = resp.json()
        for h in data.get("hosts", []):
            f.write(f"ID: {h.get('device_id')}, IPs: {h.get('associated_ips')}, Status: {h.get('status')}\n")
except Exception as e:
    with open("test_hosts_out.txt", "w") as f:
        f.write(f"Error: {e}\n")

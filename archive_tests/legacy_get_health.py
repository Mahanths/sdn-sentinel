import requests
import json
try:
    resp = requests.get("http://127.0.0.1:5000/health", timeout=2)
    data = resp.json()
    print("infrastructure.ovs:", data.get("infrastructure", {}).get("ovs"))
    print("infrastructure.onos:", data.get("infrastructure", {}).get("onos"))
    print("switches:", data.get("switches"))
except Exception as e:
    print(e)

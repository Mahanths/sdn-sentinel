import requests
resp = requests.post("http://127.0.0.1:8181/onos/v1/flows/of:0000000000000001", json={
  "priority": 40000,
  "isPermanent": True,
  "deviceId": "of:0000000000000001",
  "treatment": {
    "instructions": []
  },
  "selector": {
    "criteria": [
      {
        "type": "ETH_SRC",
        "mac": "AA:BB:CC:DD:EE:FF"
      }
    ]
  }
}, auth=("onos", "rocks"))
print("POST", resp.status_code)
resp = requests.get("http://127.0.0.1:8181/onos/v1/flows/of:0000000000000001", auth=("onos", "rocks"))
for f in resp.json()["flows"]:
    if "AA:BB:CC:DD:EE:FF" in str(f):
        print(f)

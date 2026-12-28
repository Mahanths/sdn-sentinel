import requests
resp = requests.post("http://127.0.0.1:8181/onos/v1/meters/of:0000000000000001", json={
  "deviceId": "of:0000000000000001",
  "unit": "KB_PER_SEC",
  "bands": [
    {
      "type": "DROP",
      "rate": 128,
      "burstSize": 0,
      "prec": 0
    }
  ]
}, auth=("onos", "rocks"))
print("POST meter", resp.status_code)
resp = requests.get("http://127.0.0.1:8181/onos/v1/meters", auth=("onos", "rocks"))
print(resp.json())

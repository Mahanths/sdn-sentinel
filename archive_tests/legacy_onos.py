import requests
resp = requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=("onos", "rocks"))
print(resp.json()["flows"][0] if resp.json().get("flows") else "No flows")

import requests
resp = requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=("onos", "rocks"))
if resp.status_code == 200:
    flows = resp.json().get("flows", [])
    print(f"Total flows: {len(flows)}")
    if flows:
        print("Sample treatment:", flows[0].get("treatment"))

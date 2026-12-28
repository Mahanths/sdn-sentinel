import requests
import json

try:
    resp = requests.get("http://localhost:5000/flows", timeout=5)
    with open("test_flows_out.txt", "w") as f:
        f.write(f"Status Code: {resp.status_code}\n")
        f.write(json.dumps(resp.json(), indent=2))
except Exception as e:
    with open("test_flows_out.txt", "w") as f:
        f.write(f"Error: {e}\n")

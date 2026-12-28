import requests as http_requests

def fetch_onos_metrics():
    auth = ("onos", "rocks")
    s = 0
    f = 0
    try:
        resp = requests.get("http://127.0.0.1:8181/onos/v1/devices", auth=auth, timeout=2)
        if resp.status_code == 200:
            s = sum(1 for dev in resp.json().get("devices", []) if dev.get("available"))
    except Exception as e:
        print(f"[RCA-001 PROOF] Devices Exception: {type(e).__name__}: {e}")
    try:
        resp = requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=auth, timeout=2)
        if resp.status_code == 200:
            f = sum(len(dev.get("flows", [])) for dev in resp.json().get("flows", []))
    except Exception as e:
        print(f"[RCA-001 PROOF] Flows Exception: {type(e).__name__}: {e}")
    return s, f

fetch_onos_metrics()

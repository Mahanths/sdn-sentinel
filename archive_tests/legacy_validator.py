import requests
import random
syn_ip = f"10.10.10.{random.randint(100, 250)}"
syn_mac = f"02:00:00:%02x:%02x:%02x" % (random.randint(0, 255), random.randint(0, 255), random.randint(0, 255))
payload = {
    "src_ip": syn_ip,
    "dst_ip": "8.8.8.8",
    "mac": syn_mac,
    "features": {
        "Tot Fwd Pkts": 10,
        "Tot Bwd Pkts": 10,
        "TotLen Fwd Pkts": 500,
        "TotLen Bwd Pkts": 500
    }
}
try:
    resp = requests.post("http://127.0.0.1:5000/batch_predict", json={"flows": [payload]}, timeout=5)
    print("Status:", resp.status_code)
    print("JSON:", resp.json())
except Exception as e:
    print(e)

import requests
import time
payload = {
    "src_ip": "10.10.10.99",
    "dst_ip": "10.10.10.100",
    "mac": "02:00:00:00:00:99",
    "features": {f"Dummy_Feature_{i}": 1.0 for i in range(40)}
}
payload["features"]["Tot Fwd Pkts"] = 10
payload["features"]["Tot Bwd Pkts"] = 10
payload["features"]["TotLen Fwd Pkts"] = 500
payload["features"]["TotLen Bwd Pkts"] = 500

print("Sending batch prediction request...")
t0 = time.time()
resp = requests.post("http://127.0.0.1:5000/batch_predict", json={"flows": [payload]}, timeout=5)
t1 = time.time()
print(f"Request took {t1 - t0:.3f}s")
print(f"Status Code: {resp.status_code}")
print(f"Response: {resp.json()}")

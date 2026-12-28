import requests

features = {
    "Tot Fwd Pkts": 10,
    "Tot Bwd Pkts": 10,
    "TotLen Fwd Pkts": 500,
    "TotLen Bwd Pkts": 500
}
for i in range(36):
    features[f"Dummy_Feature_{i}"] = 1.0

payload = {
    "src_ip": "10.10.10.99",
    "dst_ip": "8.8.8.8",
    "mac": "02:00:00:00:00:99",
    "features": features
}
enroll_payload = {
    "ip": "10.10.10.99",
    "mac": "02:00:00:00:00:99",
    "vendor": "SyntheticValidator"
}
requests.post("http://127.0.0.1:5000/enroll-device", json=enroll_payload, timeout=2)

try:
    resp = requests.post("http://127.0.0.1:5000/batch_predict", json={"flows": [payload]}, timeout=10)
    print("Response status:", resp.status_code)
    print(resp.json())
except Exception as e:
    print("Exception:", e)

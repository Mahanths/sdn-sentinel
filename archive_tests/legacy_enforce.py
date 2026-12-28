import requests, time

print("Testing Manual Block (mac missing)...")
payload = {
    "mac": "",
    "action": "block"
}
t0 = time.time()
resp = requests.post("http://127.0.0.1:5000/api/action", json=payload)
t1 = time.time()
print(f"Time: {t1-t0:.3f}s, Status: {resp.status_code}, Resp: {resp.json()}")

print("\nTesting Manual Block (mac present, ONOS failure expected without 6s delay)...")
payload = {
    "mac": "11:22:33:44:55:66",
    "action": "block"
}
t0 = time.time()
resp = requests.post("http://127.0.0.1:5000/api/action", json=payload)
t1 = time.time()
print(f"Time: {t1-t0:.3f}s, Status: {resp.status_code}, Resp: {resp.json()}")

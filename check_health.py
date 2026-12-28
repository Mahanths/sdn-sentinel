import requests
try:
    resp = requests.get("http://localhost:5000/health", timeout=2)
    print(f"Health: {resp.status_code}, {resp.json()}")
except Exception as e:
    print(f"Server is down: {e}")

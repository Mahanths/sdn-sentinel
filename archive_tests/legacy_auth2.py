import requests

body = {
    "window_start_ms": 1000,
    "metrics": []
}

print("=== /volumetric/ingest VALID BODY, NO KEY ===")
print(requests.post("http://localhost:5000/volumetric/ingest", json=body).json())

import requests

print("=== /admin/retrain NO KEY ===")
print(requests.post("http://localhost:5000/admin/retrain").json())

print("=== /volumetric/ingest NO KEY ===")
print(requests.post("http://localhost:5000/volumetric/ingest").json())

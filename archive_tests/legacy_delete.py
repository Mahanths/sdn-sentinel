import sys
sys.path.append("brain")
from fastapi.testclient import TestClient
from api_server import app

client = TestClient(app)
response = client.delete("/api/device/f2:82:34:94:31:ae")
print(response.status_code, response.json())

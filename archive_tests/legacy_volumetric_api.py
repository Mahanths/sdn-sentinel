import requests
import json

URL = "http://127.0.0.1:5000/volumetric/ingest"

valid_payload = {
    "schema_version": 1,
    "timestamp_ms": 1718000000000,
    "window_ms": 1000,
    "source": "telemetry-service",
    "telemetry": {
        "queue_depth": 1024,
        "volumetric_packet_drops": 0,
        "aggregation_keys_dropped": 0,
        "processing_lag_ms": 15
    },
    "victims": []
}

def test_api():
    print("Testing /volumetric/ingest API Authentication...")
    
    # 2. Missing key -> rejected
    r = requests.post(URL, json=valid_payload)
    print(f"Missing API key -> {r.status_code} (Expected 401)")
    
    # 3. Invalid key -> rejected
    # In the demo app, any non-empty key is accepted, but let's see.
    headers = {"x-api-key": "invalid-key"}
    r = requests.post(URL, json=valid_payload, headers=headers)
    print(f"Invalid API key -> {r.status_code} (In demo, any key might be accepted as valid)")
    
    # 4. Valid key + malformed payload -> rejected
    headers = {"x-api-key": "test_key"}
    malformed = {"invalid": "data"}
    r = requests.post(URL, json=malformed, headers=headers)
    print(f"Valid key + malformed payload -> {r.status_code} (Expected 422 Unprocessable Entity)")
    
    # 5. Valid key + valid payload -> accepted
    r = requests.post(URL, json=valid_payload, headers=headers)
    print(f"Valid key + valid payload -> {r.status_code} (Expected 200)")
    print(r.json())

if __name__ == "__main__":
    test_api()

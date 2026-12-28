import requests

body = {
    "schema_version": "1.0",
    "timestamp_ms": 1000,
    "window_ms": 1000,
    "source": "test",
    "telemetry": {"active_windows": 0, "dropped_keys": 0, "dropped_packets": 0, "ingest_latency_ms": 0.0},
    "victims": []
}

print("=== /volumetric/ingest VALID BODY, NO KEY ===")
print(requests.post("http://localhost:5000/volumetric/ingest", json=body).json())

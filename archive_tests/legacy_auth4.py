import requests

body = {
    "schema_version": 1,
    "timestamp_ms": 1000,
    "window_ms": 1000,
    "source": "test",
    "telemetry": {
        "active_windows": 0,
        "queue_depth": 0,
        "volumetric_packet_drops": 0,
        "aggregation_keys_dropped": 0,
        "processing_lag_ms": 0.0
    },
    "victims": []
}

print("=== /volumetric/ingest VALID BODY, NO KEY ===")
print(requests.post("http://localhost:5000/volumetric/ingest", json=body).json())

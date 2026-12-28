import sys
import logging
import asyncio
from fastapi.testclient import TestClient

sys.path.append('.')
from brain.api_server import app, model_manager, soc_store

# Ensure models are loaded
model_manager.load_models()
model_manager.v2_engine = None  # Force legacy fallback
model_manager.use_onos = True

client = TestClient(app)

print("Enrolling device...")
resp = client.post("/enroll-device", json={
    "mac": "02:00:00:11:22:33", 
    "ip": "10.0.0.111", 
    "vendor": "TestVendor"
})
print("Enroll:", resp.status_code)

# Wait for queue to process enrollment
async def wait_queue():
    import asyncio
    await asyncio.sleep(2)
asyncio.run(wait_queue())

print("Sending batch prediction...")
flow = {
    "flow_id": "test_legacy_2",
    "src_ip": "10.0.0.111", "mac": "02:00:00:11:22:33",
    "dst_ip": "10.0.0.222",
    "src_port": 1234,
    "dst_port": 80,
    "protocol": 6,
    "features": {"Tot Fwd Pkts": 5} # Doesn't need 40 features because FlowValidator is bypassed or we bypass v2_engine
}
# Wait, FlowValidator might still check 40 features in BatchPredictionRequest?
# The schema for NetworkFlow only has features: Optional[Dict[str, float]]
# Let's send the request.
resp = client.post("/batch_predict", json={"flows": [flow]})
print("Batch predict status:", resp.status_code)

# Wait for queue to process trust update
asyncio.run(wait_queue())

print("Test complete.")

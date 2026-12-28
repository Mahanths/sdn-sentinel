import sys
import threading
import time
import requests
import uvicorn
from contextlib import contextmanager

# Add project root to path
sys.path.append('.')
from brain.api_server import app, model_manager

def run_server():
    model_manager.v2_engine = None  # Force legacy fallback
    uvicorn.run(app, host="127.0.0.1", port=5005, log_level="error")

@contextmanager
def server():
    t = threading.Thread(target=run_server, daemon=True)
    t.start()
    time.sleep(3) # Wait for server to start
    try:
        yield
    finally:
        # FastAPI doesn't easily shutdown from within thread, but daemon will die on exit
        pass

if __name__ == "__main__":
    with server():
        print("Enrolling device...")
        enroll = {"mac": "02:00:00:LL:EE:GG", "ip": "10.0.0.111", "vendor": "LegacyTest"}
        resp = requests.post("http://127.0.0.1:5005/enroll-device", json=enroll)
        print("Enroll status:", resp.status_code)
        
        print("Sending batch predict to trigger legacy fallback...")
        flow = {
            "flow_id": "test_legacy_1",
            "src_ip": "10.0.0.111",
            "dst_ip": "10.0.0.222",
            "src_port": 1234,
            "dst_port": 80,
            "protocol": 6,
            "features": {"Fwd Pkt Len Max": 100} # 40 features
        }
        resp = requests.post("http://127.0.0.1:5005/batch_predict", json={"flows": [flow]})
        print("Batch predict status:", resp.status_code)
        print(resp.json())
        
        # Wait for queue to process
        time.sleep(3)
        print("Done testing.")

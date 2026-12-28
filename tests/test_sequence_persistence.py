import queue
import time
import os
import json
import threading

# We mock config and metrics to test PublisherThread
class MockConfig:
    onos_url = "http://localhost:8181"
    onos_user = "onos"
    onos_password = "password"
    shadow_mode = False
    failed_log_path = "/tmp/failed.jsonl"
    csv_out = None
    sequence_file = "/tmp/telemetry_seq_test.txt"

class MockMetrics:
    def inc(self, name):
        pass

# Setup to mock requests.post to fail sometimes
import requests
original_post = requests.post
post_attempts = 0

def mock_post(*args, **kwargs):
    global post_attempts
    post_attempts += 1
    # Fail first attempt for seq 2, pass otherwise
    if post_attempts == 2:
        raise requests.exceptions.RequestException("Mock Failure")
    
    class MockResponse:
        status_code = 200
    return MockResponse()

requests.post = mock_post

# Clean up seq file for the test
seq_file = "/tmp/telemetry_seq_test.txt"
if os.path.exists(seq_file):
    os.remove(seq_file)

from brain.telemetry_agent import PublisherThread

print("--- Test 1: First Initialization ---")
q = queue.Queue()
pub1 = PublisherThread(MockConfig(), MockMetrics(), q)
print(f"Init Sequence Number: {pub1.sequence_number}")
assert pub1.sequence_number == 1, "Should initialize to 1 when no file exists"

print("--- Test 2: Consecutive Predictions ---")
# Start thread, send 2 predictions
pub1.start()
q.put({
    "flow_id": "flow1", "if_score": 0.5, "decision": "BENIGN", "prob": 0.1, 
    "meta": {"src_ip": "1.1.1.1", "src_port": 1, "dst_ip": "2.2.2.2", "dst_port": 2}, "initiator_mac": "mac1"
})
q.put({
    "flow_id": "flow2", "if_score": 0.6, "decision": "BENIGN", "prob": 0.2, 
    "meta": {"src_ip": "1.1.1.1", "src_port": 1, "dst_ip": "2.2.2.2", "dst_port": 2}, "initiator_mac": "mac1"
})

time.sleep(1.0)
pub1.stop()
pub1.join()
print(f"Final sequence number in thread memory: {pub1.sequence_number}")

# Verify file
with open(seq_file, "r") as f:
    saved = f.read().strip()
print(f"Saved sequence number on disk: {saved}")
assert saved == "3", "After two predictions (1 and 2), the next sequence should be 3"

print("--- Test 3: Restart/Loading Persisted State ---")
q2 = queue.Queue()
pub2 = PublisherThread(MockConfig(), MockMetrics(), q2)
print(f"Loaded Sequence Number: {pub2.sequence_number}")
assert pub2.sequence_number == 3, "Should load 3 from file"

print("--- Test 4: Retry retaining the same sequence & next prediction ---")
post_attempts = 0
def mock_post_retry(*args, **kwargs):
    global post_attempts
    post_attempts += 1
    # Get sequence from payload
    payload = kwargs.get('json', {})
    seq = payload.get('sequenceNumber')
    print(f"POST attempt {post_attempts} for seq {seq}")
    
    if post_attempts == 1:
        print(" -> Mocking HTTP failure, should trigger retry")
        raise requests.exceptions.RequestException("Mock HTTP Failure")
        
    class MockResponse:
        status_code = 200
    return MockResponse()

requests.post = mock_post_retry

pub2.start()
q2.put({
    "flow_id": "flow3", "if_score": 0.5, "decision": "BENIGN", "prob": 0.1, 
    "meta": {"src_ip": "1.1.1.1", "src_port": 1, "dst_ip": "2.2.2.2", "dst_port": 2}, "initiator_mac": "mac1"
})
# Let it process and retry
time.sleep(1.5)

q2.put({
    "flow_id": "flow4", "if_score": 0.6, "decision": "BENIGN", "prob": 0.2, 
    "meta": {"src_ip": "1.1.1.1", "src_port": 1, "dst_ip": "2.2.2.2", "dst_port": 2}, "initiator_mac": "mac1"
})
time.sleep(1.0)

pub2.stop()
pub2.join()

print("--- All tests passed! ---")

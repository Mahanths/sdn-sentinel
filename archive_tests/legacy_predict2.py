import sys
import threading
import time
import asyncio
from unittest.mock import MagicMock

sys.path.append('.')
from brain.api_server import ModelManager, NetworkFlow, soc_store, normalize_mac

def run_test():
    mac = "02:00:00:LL:EE:GG"
    ip = "10.0.0.111"
    flow = NetworkFlow(
        src_ip=ip,
        dst_ip="10.0.0.222",
        mac=mac,
        vendor="TestVendor",
        features={"Tot Fwd Pkts": 5}
    )
    
    # We need to enroll it first
    soc_store._load_or_create_device(normalize_mac(mac), mac, ip, "TestVendor", "normal")
    time.sleep(1) # wait for queue
    
    model_manager = ModelManager()
    # Mock ONOS to see if it gets called
    model_manager.onos_client = MagicMock()
    model_manager.use_onos = True
    
    print("Calling model_manager.predict()...")
    res = model_manager.predict(flow)
    print("Prediction result:", res['prediction_label'])
    
    if model_manager.onos_client.enforce_policy.called:
        print("FAIL: enforce_policy was called directly!")
    else:
        print("PASS: enforce_policy was NOT called directly!")
        # Let's check if update_host put an event in the queue
        if not soc_store.policy_queue.empty():
            print("PASS: Event was queued in policy_queue!")
        else:
            print("FAIL: Event was NOT queued!")

run_test()

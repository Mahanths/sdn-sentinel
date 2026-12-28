import sys
import time
from unittest.mock import MagicMock

sys.path.append('.')
from brain.api_server import model_manager, NetworkFlow

def run_test():
    mac = "02:00:00:11:22:33"
    ip = "10.0.0.111"
    flow = NetworkFlow(
        src_ip=ip,
        dst_ip="10.0.0.222",
        mac=mac,
        vendor="TestVendor",
        features={"Tot Fwd Pkts": 5}
    )
    
    # Wait for background model loading
    while not model_manager.models_loaded:
        time.sleep(0.1)
        
    # Mock soc_store's dependencies so we can see if update_host gets called
    model_manager.soc_store.resolve_canonical_identity = MagicMock(return_value=mac)
    model_manager.soc_store.devices[mac] = {"mac": mac, "ip": ip, "trust_score": 50.0}
    model_manager.soc_store.update_host = MagicMock(return_value=mac)
    
    # Mock ONOS
    model_manager.onos_client = MagicMock()
    model_manager.use_onos = True
    
    print("Calling model_manager.predict()...")
    res = model_manager.predict(flow)
    print("Prediction result:", res['prediction_label'])
    
    if model_manager.onos_client.enforce_policy.called:
        print("FAIL: enforce_policy was called directly!")
    else:
        print("PASS: enforce_policy was NOT called directly!")
        
    if model_manager.soc_store.update_host.called:
        print("PASS: update_host was called to queue PolicyEvent!")
    else:
        print("FAIL: update_host was NOT called!")

run_test()

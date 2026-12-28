import sys
import os
import logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain.api_server import SOCStore

# Monkey patch _update_host_core to print exactly where it returns
original_update_core = SOCStore._update_host_core

def patched_update_core(self, device_id, data):
    print("DEBUG: Entered _update_host_core with device_id =", device_id)
    res = original_update_core(self, device_id, data)
    print("DEBUG: _update_host_core returning", res)
    return res

SOCStore._update_host_core = patched_update_core
store = SOCStore()
store.state = "READY"
store.running = False
res = store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
print("RESULT:", res)

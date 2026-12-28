import sys
import os
import logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain.api_server import SOCStore, PolicyEvent

original_process = SOCStore._process_policy_event
def patched_process(self, event):
    print("DEBUG: Entered _process_policy_event with event action =", event.action)
    res = original_process(self, event)
    print("DEBUG: _process_policy_event finished, result =", event.result)
    return res
SOCStore._process_policy_event = patched_process

original_handle = SOCStore._handle_background_event_transaction
def patched_handle(self, event):
    print("DEBUG: Entered _handle_background_event_transaction")
    res = original_handle(self, event)
    print("DEBUG: _handle_background_event_transaction returned", res)
    return res
SOCStore._handle_background_event_transaction = patched_handle

original_update = SOCStore._update_host_core
def patched_update(self, device_id, data):
    print("DEBUG: Entered _update_host_core")
    res = original_update(self, device_id, data)
    print("DEBUG: _update_host_core returned", res)
    return res
SOCStore._update_host_core = patched_update

store = SOCStore()
store.state = "READY"
store.devices.clear()
store.ip_device_map.clear()
store.running = False
res = store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
print("RESULT:", res)

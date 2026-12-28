import sys
import os
import logging
import inspect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain.api_server import SOCStore

# Monkey patch _update_host_core to trace every line
original_update_core = SOCStore._update_host_core

def trace_calls(frame, event, arg):
    if event == 'return' and frame.f_code.co_name == '_update_host_core':
        print(f"DEBUG: returning {arg} from line {frame.f_lineno}")
    return trace_calls

def patched_update_core(self, device_id, data):
    print("DEBUG: Entered _update_host_core with device_id =", device_id)
    sys.settrace(trace_calls)
    res = original_update_core(self, device_id, data)
    sys.settrace(None)
    print("DEBUG: _update_host_core returning", res)
    return res

SOCStore._update_host_core = patched_update_core
store = SOCStore()
store.state = "READY"
store.devices.clear()
store.ip_device_map.clear()
store.running = False
res = store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
print("RESULT:", res)

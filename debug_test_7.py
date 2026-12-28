import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain.api_server import SOCStore

original_update = SOCStore.update_host

def trace_calls(frame, event, arg):
    if frame.f_code.co_name == 'update_host':
        print(f"DEBUG: trace {event} at line {frame.f_lineno}")
        if event == 'return':
            print(f"DEBUG: return arg = {arg}")
    return trace_calls

def patched_update(self, **kwargs):
    sys.settrace(trace_calls)
    res = original_update(self, **kwargs)
    sys.settrace(None)
    return res

SOCStore.update_host = patched_update

store = SOCStore()
store.state = "READY"
store.devices.clear()
store.ip_device_map.clear()
store.running = False
res = store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
print("RESULT:", res)

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain.api_server import SOCStore

original_update = SOCStore.update_host
def patched_update(self, **kwargs):
    print("DEBUG: Entered update_host with kwargs", kwargs)
    res = original_update(self, **kwargs)
    print("DEBUG: update_host returning", res)
    return res

SOCStore.update_host = patched_update

store = SOCStore()
store.state = "READY"
store.devices.clear()
store.ip_device_map.clear()
store.running = False
res = store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
print("RESULT:", res)

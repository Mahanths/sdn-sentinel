import sys
import os
import logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain.api_server import SOCStore

logging.basicConfig(level=logging.DEBUG)

store = SOCStore()
store.state = "READY"
store.running = False
res = store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
print("RESULT:", res)

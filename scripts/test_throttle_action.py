import sys, os, time
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from brain.onos_client import ONOSController

client = ONOSController(onos_ip="127.0.0.1", onos_port=8181, enabled=True)
mac = "2A:FD:34:F4:0D:EC" # Or any existing host in our setup
ip = "10.0.0.5"

print("========================================")
print(f"Submitting MANUAL THROTTLE command for {mac} ({ip})...")
print("========================================")
tx_id = client.enforce_policy("rate_limit", ip, mac, None, is_permanent=True, is_manual=True, rate_kbps=1000)

if not isinstance(tx_id, str):
    print(f"Failed to submit: {tx_id}")
    sys.exit(0)

print(f"Transaction/Execution ID: {tx_id}")
result = client.wait_for_transaction(tx_id, timeout=20)
print(f"Status Result: {result}")

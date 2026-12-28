import sys, os, time
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from brain.onos_client import ONOSController

client = ONOSController(onos_ip="127.0.0.1", onos_port=8181, enabled=True)
mac = "INVALID_MAC"
ip = "10.0.0.99"

print("========================================")
print(f"2. Submitting FAILURE MANUAL BLOCK command for {mac} ({ip})...")
print("========================================")
tx_id = client.enforce_policy("blocked", ip, mac, None, is_permanent=True, is_manual=True)

if not isinstance(tx_id, str):
    print(f"Failed to submit: {tx_id}")
    sys.exit(0)

print(f"Transaction/Execution ID: {tx_id}")
result = client.wait_for_transaction(tx_id, timeout=10)
print(f"Status Result: {result}")

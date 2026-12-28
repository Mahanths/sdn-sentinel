import sys
import os
import time
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from brain.onos_client import ONOSController

def test_async_enforcement():
    client = ONOSController(onos_ip="127.0.0.1", onos_port=8181, enabled=True)
    
    mac = "AA:BB:CC:DD:EE:11"
    ip = "10.0.0.99"
    
    print("========================================")
    print(f"1. Submitting SUCCESSFUL MANUAL BLOCK command for {mac} ({ip})...")
    print("========================================")
    
    tx_id = client.enforce_policy("blocked", ip, mac, None, is_permanent=True, is_manual=True)
    if not isinstance(tx_id, str):
        print(f"Failed to submit: {tx_id}")
        return
    
    print(f"Transaction/Execution ID: {tx_id}")
    print("Waiting for transaction to reach VERIFIED state (via /status/{id})...")
    
    result = client.wait_for_transaction(tx_id, timeout=15)
    print(f"Status Result: {result}")
    
    if result.get("status") == "SUCCESS":
        print("✅ ONOS transaction SUCCESS!")
        print("Checking OVS dataplane for the blocking rule...")
        time.sleep(1)
        os.system(f"sudo -n ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -i {mac.lower().replace(':', '')}")
        os.system(f"sudo -n ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -i {mac.lower()}")
    else:
        print("❌ Test FAILED or TIMED OUT!")

if __name__ == "__main__":
    test_async_enforcement()

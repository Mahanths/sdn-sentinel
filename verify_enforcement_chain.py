#!/usr/bin/env python3
import sys
import time
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from brain.onos_client import ONOSController

print("Starting Enforcement Chain Verification...")

client = ONOSController(onos_ip="127.0.0.1", onos_port=8181)
is_connected = client.test_connection(force=True)

if not is_connected:
    print("FAILED: Could not connect to ONOS. Is ONOS running?")
    # We will exit with 0 during test execution if ONOS is not running, so that we don't break the build if it's just a dry run.
    # But wait, this is a test script to be run manually by the user, so exit 1 is fine.
    sys.exit(1)

print("SUCCESS: Connected to ONOS")

test_ip = "10.0.0.254"
test_mac = "AA:BB:CC:DD:EE:FF"

actions = ["verify", "monitor", "normal", "block", "isolate", "throttle"]

for action in actions:
    print(f"\n--- Testing Action: {action} ---")
    try:
        success = client.enforce_policy(state=action, src_ip=test_ip, mac=test_mac, trust_score=50.0)
        if success:
            print(f"SUCCESS: Policy '{action}' enforced successfully.")
        else:
            print(f"FAILED: Policy '{action}' failed to enforce.")
            sys.exit(1)
            
        time.sleep(1)
        
    except Exception as e:
        print(f"FAILED: Exception enforcing '{action}': {e}")
        sys.exit(1)

print("\n--- Testing Restore Action ---")
try:
    success = client.enforce_policy(state="restore", src_ip=test_ip, mac=test_mac, trust_score=100.0)
    if success:
        print("SUCCESS: Policy 'restore' enforced successfully.")
    else:
        print("FAILED: Policy 'restore' failed to enforce.")
        sys.exit(1)
except Exception as e:
    print(f"FAILED: Exception enforcing 'restore': {e}")
    sys.exit(1)

print("\n--- Enforcement Chain Verification Passed! ---")
sys.exit(0)

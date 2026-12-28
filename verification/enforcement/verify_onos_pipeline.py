#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5G: ONOS Client Verification
Bypasses the API server and calls onos_client directly to trace REST requests.
"""
import sys
import json
import time

sys.path.insert(0, "/home/mahanth-s/sdnproject")

try:
    from brain.onos_client import ONOSController
except ImportError as e:
    print(f"Error importing ONOSController: {e}")
    sys.exit(1)

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def verify_onos_pipeline(test_ip="10.10.10.100", test_mac="00:00:00:00:00:99"):
    header("Phase 5G: ONOS Client Verification")
    
    print("Initializing ONOSController instance...")
    client = ONOSController(onos_ip="127.0.0.1", onos_port=8181, enabled=True)
    
    print("\n1. Connectivity Check")
    start = time.time()
    is_connected = client.test_connection(force=True)
    latency = (time.time() - start) * 1000
    print(f"Connected: {is_connected} ({latency:.2f} ms)")
    
    if not is_connected:
        print("❌ ONOS is not connected or reachable.")
        return
        
    print("\n2. Pushing Mock Block Rule")
    print(f"Target IP : {test_ip}")
    print(f"Target MAC: {test_mac}")
    
    start = time.time()
    # enforce_policy(state, src_ip, mac, trust_score)
    success = client.enforce_policy("blocked", test_ip, mac=test_mac, trust_score=10.0)
    latency = (time.time() - start) * 1000
    
    print(f"Success   : {success}")
    print(f"Latency   : {latency:.2f} ms")
    
    print("\n3. Active Policies Cache")
    active = client.active_policies.get(test_ip)
    if active:
        print(f"State     : {active.get('state')}")
        print(f"Priority  : {active.get('priority')}")
        print(f"Cookie    : {active.get('cookie')}")
    else:
        print("No active policy found in cache.")
        
    print("\nSubsystem : ONOS REST Client")
    print("Expected  : True, Latency < 100ms, Cache updated")
    print(f"Observed  : {success}, {latency:.2f}ms")
    
    if success:
        print("Evidence  : REST API successfully accepted the flow rule.")
        print("Conclusion: ONOS Client is fully functional.")
        print("Next Stage: verify_openflow_installation.py")
    else:
        print("Evidence  : enforce_policy returned False.")
        print("Conclusion: ONOS Client failed to communicate with the controller.")

if __name__ == "__main__":
    verify_onos_pipeline()

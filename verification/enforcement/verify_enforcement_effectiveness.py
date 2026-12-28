#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5I/5H: Enforcement Effectiveness Verification

Proves that an installed flow rule is actually matching and dropping traffic.
Workflow:
1. Find a device in 'blocked' state.
2. Query ONOS REST to find its DROP flow rule and record the initial packet counter.
3. Generate traffic (ping) to the blocked IP.
4. Query ONOS REST again and verify the packet counter incremented.
"""
import sys
import time
import requests
import subprocess

API_BASE = "http://localhost:5000"
ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")

def header(t):
    print(f"\n{'='*80}\n  {t}\n{'='*80}")

def step(n, t):
    print(f"\n  [{n}] {t}")

def get_mininet_target():
    try:
        resp = requests.get(f"{API_BASE}/hosts", timeout=5)
        for h in resp.json():
            ip  = h.get("primary_ip") or h.get("ip")
            mac = h.get("mac_address") or h.get("mac") or h.get("device_id")
            # Target a non-protected mininet host
            if ip == "10.10.10.103":
                return mac, ip
    except:
        pass
    return None, None

def get_onos_flow(target_ip, target_mac):
    try:
        f_resp = requests.get(f"{ONOS_BASE}/flows/of:0000000000000001", auth=ONOS_AUTH, timeout=3)
        for f in f_resp.json().get("flows", []):
            if f.get("priority", 0) >= 20000:
                crit = f.get("selector", {}).get("criteria", [])
                for c in crit:
                    if target_ip and c.get("type") == "IPV4_SRC" and target_ip == c.get("ip", "").split('/')[0]:
                        return f
                    elif target_mac and c.get("type") == "ETH_SRC" and target_mac.lower() == c.get("mac", "").lower():
                        return f
    except:
        pass
    return None

def verify_effectiveness():
    header("Phase 5I: Enforcement Effectiveness Verification")

    step("1", "Finding the mininet device (10.10.10.103) and blocking it")
    target_mac, target_ip = get_mininet_target()
    if not target_mac:
        print("    ❌ Mininet device 10.10.10.103 not found in Dashboard.")
        return
    print(f"    Target: MAC={target_mac} IP={target_ip}")
    
    # Block it
    resp = requests.post(f"{API_BASE}/actions", json={"device_id": target_mac, "action": "block"})
    if resp.status_code == 200:
        print("    ✅ Block action submitted successfully")
    else:
        print(f"    ❌ Failed to submit block action: {resp.text}")
        return
        
    time.sleep(1.0) # Wait for ONOS

    step("2", "Checking initial ONOS flow packet counters")
    flow_before = get_onos_flow(target_ip, target_mac)
    if not flow_before:
        print("    ❌ Could not find ONOS flow for device.")
        return
    
    flow_id = flow_before.get("id")
    pkts_before = int(flow_before.get("packets", 0))
    print(f"    ✅ Flow ID : {flow_id}")
    print(f"    ✅ Packets : {pkts_before}")

    print("\n[3] Generating test traffic (spoofing UDP from target IP)")
    print(f"    Sending UDP packets from {target_ip} to trigger the DROP rule...")
    
    print("\n[3] Generating test traffic (Standard ICMP Ping)")
    print(f"    Pinging {target_ip} from the host...")
    print(f"    The target will attempt to send an Echo Reply with Source IP {target_ip}.")
    print(f"    This reply MUST hit the OpenFlow DROP rule and increment its counter.")
    
    packets_sent = 0
    try:
        # Send 10 pings. We expect 100% packet loss because the replies will be dropped!
        cmd = ["ping", "-c", "10", "-W", "1", target_ip]
        print(f"    Running: {' '.join(cmd)}")
        # We use run() and don't check=True because ping will return 1 (failure) when packets are dropped!
        subprocess.run(cmd, capture_output=True)
        packets_sent = 10
        print(f"    ✅ Sent {packets_sent} ICMP requests to {target_ip}.")
        print(f"    (If the rule works, the replies from {target_ip} were dropped inside OVS)")
        
    except Exception as e:
        print(f"    ❌ Failed to send ICMP traffic: {e}")
        print("\n  ❌ VERIFICATION INCONCLUSIVE: Traffic generation failed.")
        
        # Cleanup before aborting
        print("\n[Cleanup] Unblocking device...")
        requests.post(f"{API_BASE}/actions", json={"device_id": target_mac, "action": "unblock"})
        return
    
    # Wait for ONOS stats to update (OpenFlow stat polling can take 5-10s)
    print("    Waiting 15 seconds for ONOS counter synchronization...")
    time.sleep(15)

    print("\n[4] Checking final ONOS flow packet counters")
    flow_after = get_onos_flow(target_ip, target_mac)
    if not flow_after:
        print("    ❌ Could not find ONOS flow after traffic generation.")
        return
        
    pkts_after = int(flow_after.get("packets", 0))
    print(f"    ✅ Flow ID : {flow_after.get('id')}")
    print(f"    ✅ Packets : {pkts_after}")
    
    delta = pkts_after - pkts_before
    print(f"\n    Packet Delta: {delta}")

    print("\n[5] Cleanup — unblocking device")
    cleanup = requests.post(f"{API_BASE}/actions", json={"device_id": target_mac, "action": "unblock"})
    print(f"    HTTP {cleanup.status_code}")

    print("\n================================================================================")
    print("  Conclusion")
    print("================================================================================\n")
    if delta > 0:
        print(f"  ✅ PROVEN: The flow rule actively matched {delta} packets.")
        print(f"  Phase 5I and 5H (Effectiveness & Counters) are complete.")
    else:
        print(f"  ❌ FAILED: The packet counter did not increment.")
        print(f"  Rule was Installed but NOT Effective for traffic originating from the host.")
        print("\n  POSSIBLE REASONS FOR FAILURE (Phase 5I Root Cause):")
        print("    1. Datapath Bypass: The host's routing sends traffic via an interface NOT attached to the OpenFlow bridge.")
        print("    2. Match Mismatch: The host's actual MAC address on the egress interface differs from the ETH_SRC rule.")
        print("    3. Controller Desync: OpenFlow is dropping it, but ONOS hasn't fetched the counters yet.")

if __name__ == "__main__":
    verify_effectiveness()

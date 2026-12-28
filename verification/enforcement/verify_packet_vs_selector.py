#!/usr/bin/env python3
"""
verify_packet_vs_selector.py

Captures a packet from the real h3 Mininet host (10.10.10.103) using
tcpdump and compares its Layer-2/3 headers against the installed ONOS
OpenFlow selector to identify any mismatch.

Requirements: tcpdump must be installed.
"""
import subprocess
import requests
import json
import re

ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")
TARGET_IP = "10.10.10.103"
TARGET_MAC = "08:00:27:be:7e:83"
CAPTURE_IFACE = "ovs-wan"  # The OVS internal port that connects to the host

def get_onos_selector():
    resp = requests.get(f"{ONOS_BASE}/flows/of:0000000000000001", auth=ONOS_AUTH, timeout=3)
    for f in resp.json().get("flows", []):
        if f.get("priority", 0) >= 20000:
            crit = f.get("selector", {}).get("criteria", [])
            for c in crit:
                if c.get("type") == "IPV4_SRC" and c.get("ip", "").split('/')[0] == TARGET_IP:
                    return f, crit
    return None, None

def main():
    print("================================================================================")
    print("  Packet vs OpenFlow Selector Comparison")
    print("================================================================================\n")

    print("[1] Fetching installed OpenFlow selector from ONOS...")
    flow, crit = get_onos_selector()
    if not flow:
        print(f"❌ No rule found for {TARGET_IP}. Please trigger block first.")
        return

    print(f"  Flow Priority : {flow.get('priority')}")
    print(f"  Table ID      : {flow.get('tableId')}")
    print("  Match Fields:")
    for c in crit:
        print(f"    {c.get('type')} = {c.get('ip') or c.get('mac') or c.get('protocol') or c.get('ethType') or c.get('udpPort')}")

    rule_eth_src = next((c.get("mac") for c in crit if c.get("type") == "ETH_SRC"), None)
    rule_ip_src  = next((c.get("ip","").split('/')[0] for c in crit if c.get("type") == "IPV4_SRC"), None)
    rule_eth_type= next((c.get("ethType") for c in crit if c.get("type") == "ETH_TYPE"), None)

    print("\n[2] Capturing one real packet from OVS switch port...")
    print(f"  Interface: {CAPTURE_IFACE}")
    print(f"  Filter: src host {TARGET_IP}")

    try:
        result = subprocess.run(
            ["sudo", "-n", "tcpdump", "-i", CAPTURE_IFACE, "-c", "3", "-e", f"src host {TARGET_IP}",
             "--immediate-mode", "-n"],
            capture_output=True, text=True, timeout=10
        )
        output = result.stdout + result.stderr
        print(f"\n  tcpdump output:\n{output[:1000]}")

        # Try to extract MAC from output
        mac_match = re.search(r"(\S+:\S+:\S+:\S+:\S+:\S+) > ", output)
        if mac_match:
            observed_mac = mac_match.group(1)
            print(f"\n[3] Comparison:")
            print(f"  Rule ETH_SRC     : {rule_eth_src}")
            print(f"  Observed ETH_SRC : {observed_mac}")
            if rule_eth_src and observed_mac.lower() == rule_eth_src.lower():
                print("  ✅ MAC MATCH — The rule should match this traffic.")
            else:
                print("  ❌ MAC MISMATCH — The rule will NOT match this traffic. This is the root cause.")
        else:
            print("\n  ❌ No packets captured on this interface from the target IP.")
            print("     Possible causes:")
            print("     1. Host h3 is not reachable or not generating traffic.")
            print("     2. Traffic is not arriving on 'ovs-wan'. Check bridge ports.")
            print("     3. Run 'mininet> h3 ping 10.10.10.102' to generate real traffic.")

    except subprocess.TimeoutExpired:
        print("  ❌ No packets captured within 10 seconds.")
        print("     Trigger traffic first: mininet> h3 ping 10.10.10.102")
    except Exception as e:
        print(f"  ❌ tcpdump failed: {e}")

if __name__ == "__main__":
    main()

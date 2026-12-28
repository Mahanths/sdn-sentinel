#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5I Root Cause Verification
verify_datapath_route.py

Traces the forwarding path from the host to the target IP to determine
if traffic actually traverses the OpenFlow enforced bridge (s1).
"""
import subprocess
import re

def run_cmd(cmd):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return res.stdout.strip()
    except:
        return ""

def main():
    print("================================================================================")
    print("  Datapath Route Verification")
    print("================================================================================\n")

    target_ip = "10.10.10.102"
    print(f"Tracing datapath for target IP: {target_ip}")
    
    route = run_cmd(f"ip route get {target_ip}")
    print(f"\n[1] IP Routing Table:\n{route}")
    
    if "dev" in route:
        dev = route.split("dev")[1].split()[0].strip()
        print(f"    ➡️ Packets route out via interface: {dev}")
    else:
        print("    ❌ Could not determine egress interface.")
        return

    # Check if interface is part of an OVS bridge
    ovs_ports = run_cmd("sudo -n ovs-vsctl show")
    print(f"\n[2] OVS Topology Check for '{dev}':")
    
    if dev in ovs_ports:
        print(f"    ✅ Interface {dev} is attached to OVS.")
        # Find which bridge it belongs to
        current_bridge = "Unknown"
        for line in ovs_ports.split('\n'):
            if "Bridge" in line:
                current_bridge = line.split("Bridge")[1].strip()
            if dev in line:
                print(f"    ➡️ Attached to Bridge: {current_bridge}")
                if "s1" not in current_bridge:
                    print("    ⚠️ WARNING: Not attached to 's1'. OpenFlow rules are on 's1'!")
    else:
        print(f"    ❌ Interface {dev} is NOT attached to OVS directly.")
        print("       (Check if it's a veth pair or a router port.)")

    print("\n[3] Interface MAC Check:")
    ip_a = run_cmd(f"ip link show {dev}")
    mac_match = re.search(r"link/ether ([\w:]+)", ip_a)
    if mac_match:
        mac = mac_match.group(1)
        print(f"    Interface MAC: {mac}")
        print("    ⚠️ Does this MAC match the ETH_SRC in the OpenFlow DROP rule?")
    
    print("\n[4] Datapath Flow Trace:")
    # We can try to use ovs-appctl if we know the datapath
    print("    Running: ovs-appctl ofproto/trace s1 in_port=LOCAL,dl_src={MAC},nw_src=10.10.10.1,nw_dst=10.10.10.102 -generate")
    if mac_match:
        trace_cmd = f"sudo -n ovs-appctl ofproto/trace s1 in_port=LOCAL,dl_src={mac_match.group(1)},nw_src=10.10.10.1,nw_dst=10.10.10.102,nw_proto=17"
        trace_out = run_cmd(trace_cmd)
        print(f"\nTrace Result:\n{trace_out[:1000]}")
        if "drop" in trace_out.lower():
            print("\n  ✅ DATAPATH TRACE CONFIRMS PACKET WOULD BE DROPPED.")
        else:
            print("\n  ❌ DATAPATH TRACE CONFIRMS PACKET BYPASSES DROP RULE.")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
verify_table_pipeline.py
Traces the OpenFlow table traversal to determine whether packets
ever reach the table containing the enforcement rule.
"""
import subprocess

def run_cmd(cmd):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return res.stdout.strip()
    except Exception as e:
        return f"Error: {e}"

def main():
    print("================================================================================")
    print("  Verify OpenFlow Table Pipeline")
    print("================================================================================\n")
    
    # We trace from s1-eth3 (the interface connecting mininet h3 to s1)
    # Using the MAC of h3: 08:00:27:be:7e:83
    # IP of h3: 10.10.10.103
    print("Tracing packet from h3 (10.10.10.103) into s1 bridge...")
    
    # Let's find the port number of the interface associated with 10.10.10.103 in s1
    print("\n[1] Finding Ingress Port")
    # In mininet, it is typically s1-eth3 if h3 is connected to s1. We can just use the port name.
    # But since we want to be sure, we can also trace with dl_src and nw_src and let OVS figure out the port.
    # We use in_port="s1-eth3" as an educated guess for h3's connection to s1.
    trace_cmd = 'sudo -n ovs-appctl ofproto/trace s1 in_port="s1-eth3",dl_src=08:00:27:be:7e:83,nw_src=10.10.10.103,nw_dst=10.10.10.102,dl_type=0x0800'
    print(f"Running: {trace_cmd}")
    
    out = run_cmd(trace_cmd)
    
    if "password is required" in out or "Error" in out:
        print("\n❌ Failed to run ovs-appctl. Please ensure you run this script with appropriate privileges or use passwordless sudo.")
        return
        
    print("\n[2] Trace Output:\n")
    print(out)
    
    print("\n[3] Analysis:\n")
    if "drop" in out.lower():
        print("✅ Packet reaches the DROP rule in the pipeline.")
    else:
        print("❌ Packet does NOT reach the DROP rule. It might be forwarded or dropped by a different table.")

if __name__ == "__main__":
    main()

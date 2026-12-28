#!/usr/bin/env python3
"""
verify_openflow_listener.py
Verifies that ONOS is actually listening on TCP port 6653 (OpenFlow).
Reports listening address, IPv4/IPv6, PID, process, and socket state.
"""
import subprocess, re

def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        return r.stdout.strip(), r.stderr.strip()
    except Exception as e:
        return "", str(e)

def main():
    print("================================================================================")
    print("  verify_openflow_listener.py — Is ONOS listening on TCP 6653?")
    print("================================================================================\n")

    # ss is more reliable than netstat on modern Linux
    out, _ = run("ss -tlnp | grep 6653")
    if out:
        print("✅ Port 6653 is LISTENING:\n")
        for line in out.split('\n'):
            print(f"  {line}")
    else:
        print("❌ Port 6653 is NOT listening according to 'ss -tlnp'.")

    print()

    # Also try netstat as fallback
    out2, _ = run("netstat -tlnp 2>/dev/null | grep 6653")
    if out2:
        print("  (netstat confirmation):")
        for line in out2.split('\n'):
            print(f"  {line}")

    print()

    # Check which process owns 6653
    out3, _ = run("sudo -n lsof -i TCP:6653 -sTCP:LISTEN 2>/dev/null")
    if out3:
        print("Process owning port 6653:")
        for line in out3.split('\n'):
            print(f"  {line}")
    else:
        # Try without sudo
        out4, _ = run("lsof -i TCP:6653 -sTCP:LISTEN 2>/dev/null")
        if out4:
            print("Process owning port 6653:")
            for line in out4.split('\n'):
                print(f"  {line}")
        else:
            print("  (could not determine process — may need sudo)")

    print()

    # Show what address ONOS is bound to
    print("IPv4/IPv6 binding detail:")
    out5, _ = run("ss -tlnp '( dport = :6653 or sport = :6653 )'")
    if out5:
        for line in out5.split('\n'):
            print(f"  {line}")
    else:
        print("  No socket found on 6653.")

    print()

    # Check OVS is trying to connect to the right address
    out6, _ = run("sudo -n ovs-vsctl get-controller s1")
    print(f"OVS configured controller target: {out6 or '(empty — not configured)'}")

if __name__ == "__main__":
    main()

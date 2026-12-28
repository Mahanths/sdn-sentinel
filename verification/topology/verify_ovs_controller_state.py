#!/usr/bin/env python3
"""
verify_ovs_controller_state.py
Collects complete OVS controller state for bridge s1 and reports
configured controller, current connection state, last error, and
seconds since last connect.
"""
import subprocess

def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1

def main():
    print("================================================================================")
    print("  verify_ovs_controller_state.py — OVS Controller State for s1")
    print("================================================================================\n")

    checks = [
        ("Configured Controller",   "sudo -n ovs-vsctl get-controller s1"),
        ("Fail Mode",               "sudo -n ovs-vsctl get bridge s1 fail_mode"),
        ("Protocols",               "sudo -n ovs-vsctl get bridge s1 protocols"),
        ("Controller List (full)",  "sudo -n ovs-vsctl list controller"),
        ("ovs-vsctl show",          "sudo -n ovs-vsctl show"),
    ]

    for label, cmd in checks:
        out, err, rc = run(cmd)
        print(f"[{label}]")
        if out:
            for line in out.split('\n'):
                print(f"  {line}")
        if err and rc != 0:
            print(f"  ❌ Error: {err}")
        print()

    # Specifically extract the is_connected field from the controller record
    print("[Controller Connection Detail]")
    out, _, _ = run("sudo -n ovs-vsctl list controller")
    if out:
        important_keys = ["target", "is_connected", "connection_mode",
                          "inactivity_probe", "status", "role",
                          "local_ip", "local_port"]
        for line in out.split('\n'):
            for key in important_keys:
                if line.strip().startswith(key):
                    print(f"  {line.strip()}")
    else:
        print("  (Could not read controller record)")

    print()
    print("[OVS Service Status]")
    out2, _, _ = run("sudo -n systemctl is-active ovs-vswitchd 2>/dev/null || systemctl is-active openvswitch-switch 2>/dev/null || echo unknown")
    print(f"  ovs-vswitchd: {out2}")

if __name__ == "__main__":
    main()

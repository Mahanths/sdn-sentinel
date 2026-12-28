#!/usr/bin/env python3
"""
verify_bootstrap_assumption.py
Inspects the exact predicate in ensure_connected() that returns False.
Runs the same check as the bootstrap code and reports the exact failing condition.
"""
import subprocess

def run_cmd(cmd, timeout=5):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1

def main():
    print("================================================================================")
    print("  verify_bootstrap_assumption.py — Exact ensure_connected() Predicate")
    print("================================================================================\n")

    print("The bootstrap's ensure_connected() check is:")
    print('  out, err, code = run_cmd("sudo -n ovs-vsctl show")')
    print('  if code == 0 and "is_connected: true" in out.lower():')
    print('      return True')
    print('  return False\n')

    print("Running: sudo -n ovs-vsctl show")
    out, err, code = run_cmd("sudo -n ovs-vsctl show")
    
    print(f"\n  Return code : {code}")
    print(f"  stderr      : {err or '(none)'}")
    print(f"\n  Full output:\n")
    if out:
        for line in out.split('\n'):
            print(f"    {line}")
    else:
        print("    (empty)")

    print()
    is_connected_present = "is_connected: true" in out.lower()
    print(f"  Predicate check: 'is_connected: true' in output.lower()")
    print(f"  → Result: {is_connected_present}")
    print()

    if code != 0:
        print("❌ FAILING CONDITION: ovs-vsctl returned non-zero exit code.")
        print("   The sudo -n is failing (password required) or ovs is broken.")
    elif not is_connected_present:
        print("❌ FAILING CONDITION: 'is_connected: true' string NOT found in output.")
        if "is_connected: false" in out.lower():
            print("   OVS shows 'is_connected: false' — the session is not established.")
            print("   ONOS is not accepting the OpenFlow connection.")
        elif "controller" not in out.lower():
            print("   No controller entry found in 'ovs-vsctl show' output at all.")
            print("   The controller was never set, or the bridge was recreated.")
        else:
            print("   Controller entry exists but is_connected is absent or false.")
    else:
        print("✅ PASSING: 'is_connected: true' IS present.")
        print("   The bootstrap predicate should succeed. Re-run start_project.sh.")

if __name__ == "__main__":
    main()

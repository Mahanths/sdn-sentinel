#!/usr/bin/env python3
"""
SDN SENTINEL — NAT & Internet Pipeline Verification
Read-only for production state (creates a temporary test namespace to simulate a real host).

WHY:
The previous check `ping -I ovs-router 8.8.8.8` was a false negative. It forced 
packets OUT of the host INTO the SDN seeking the internet. We must test packets 
coming FROM the SDN and routing OUT via the host's NAT.

This script:
  1. Identifies the active WAN interface.
  2. Inspects iptables FORWARD and NAT chains.
  3. Creates a temporary network namespace (`sdn-test`) with IP 10.10.10.99.
  4. Attaches it to OVS bridge `s1`.
  5. Attempts to ping 8.8.8.8 from inside the namespace (the true data plane path).
  6. Cleans up the test namespace.
"""

import subprocess, json, sys, os, datetime

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"

def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def cmd(args, timeout=6):
    try:
        r = subprocess.run(["sudo", "-n"] + args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw = {}
    results = []

    # 1. Get WAN Interface
    wan_out, _, _ = cmd(["ip", "route"])
    wan_if = ""
    for line in wan_out.split('\n'):
        if line.startswith("default"):
            parts = line.split()
            if "dev" in parts:
                wan_if = parts[parts.index("dev") + 1]
                break
    raw["wan_if"] = wan_if

    results.append({
        "check": "Host WAN Interface detected",
        "pass": bool(wan_if),
        "observed": wan_if,
        "detail": "No default gateway found on host" if not wan_if else ""
    })

    # 2. Check iptables NAT
    nat_out, _, rc = cmd(["iptables", "-t", "nat", "-S", "POSTROUTING"])
    raw["nat_rules"] = nat_out
    has_masq = f"-o {wan_if} -j MASQUERADE" in nat_out if wan_if else False
    
    results.append({
        "check": "MASQUERADE rule present for WAN",
        "pass": has_masq,
        "observed": "Rule found" if has_masq else "Rule missing",
        "detail": "" if has_masq else f"Missing NAT rule for {wan_if}"
    })

    # 3. Check iptables FORWARD order
    fwd_out, _, rc = cmd(["iptables", "-S", "FORWARD"])
    raw["fwd_rules"] = fwd_out
    
    # Check if ovs-router rules exist
    has_fwd = "-i ovs-router" in fwd_out
    
    # 4. Simulate real host ping via Namespace
    print("[*] Creating temporary test namespace (sdn-test)...")
    
    # Cleanup any old run
    cmd(["ip", "netns", "del", "sdn-test"])
    cmd(["ip", "link", "del", "veth-test-br"])
    
    # Setup
    cmd(["ip", "netns", "add", "sdn-test"])
    cmd(["ip", "link", "add", "veth-test-br", "type", "veth", "peer", "name", "veth-test-ns"])
    cmd(["ip", "link", "set", "veth-test-ns", "netns", "sdn-test"])
    
    # Bridge attachment
    cmd(["ovs-vsctl", "add-port", "s1", "veth-test-br"])
    cmd(["ip", "link", "set", "veth-test-br", "up"])
    
    # Namespace IP config
    cmd(["ip", "netns", "exec", "sdn-test", "ip", "addr", "add", "10.10.10.99/24", "dev", "veth-test-ns"])
    cmd(["ip", "netns", "exec", "sdn-test", "ip", "link", "set", "veth-test-ns", "up"])
    cmd(["ip", "netns", "exec", "sdn-test", "ip", "route", "add", "default", "via", "10.10.10.1"])
    
    print("[*] Pinging gateway (10.10.10.1) from sdn-test namespace...")
    gw_out, _, gw_rc = cmd(["ip", "netns", "exec", "sdn-test", "ping", "-c", "2", "-W", "2", "10.10.10.1"])
    
    results.append({
        "check": "Test NS -> Gateway (10.10.10.1)",
        "pass": gw_rc == 0,
        "observed": "OK" if gw_rc == 0 else "FAIL",
        "detail": gw_out[-100:].replace('\n', ' ') if gw_rc != 0 else ""
    })

    print("[*] Pinging Internet (8.8.8.8) from sdn-test namespace...")
    inet_out, _, inet_rc = cmd(["ip", "netns", "exec", "sdn-test", "ping", "-c", "2", "-W", "3", "8.8.8.8"])
    
    # Teardown
    print("[*] Cleaning up test namespace...")
    cmd(["ovs-vsctl", "del-port", "s1", "veth-test-br"])
    cmd(["ip", "link", "del", "veth-test-br"])
    cmd(["ip", "netns", "del", "sdn-test"])

    results.append({
        "check": "Test NS -> Internet (8.8.8.8) via NAT",
        "pass": inet_rc == 0,
        "observed": "OK" if inet_rc == 0 else "FAIL",
        "detail": inet_out[-150:].replace('\n', ' ') if inet_rc != 0 else "Likely FORWARD chain DROP or MASQUERADE issue"
    })

    # Report Writer
    os.makedirs(REPORT_DIR, exist_ok=True)
    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_nat_pipeline.txt")
    
    pass_c = sum(1 for r in results if r.get("pass"))
    fail_c = sum(1 for r in results if not r.get("pass"))

    lines = [
        "=" * 70,
        "  SDN SENTINEL — NAT & Internet Pipeline Verification",
        "  Read-only (temporary namespace used). Safe to run repeatedly.",
        f"  Report File: {txt_path}",
        "=" * 70, "",
        "  ── NAT Pipeline Checks ──", "",
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines.append(f"  {r['check']:<42} {sym:<10} {r.get('observed', '')}")
        if not r["pass"] and r.get("detail"):
            lines.append(f"    └─ Detail: {r['detail']}")

    lines += [
        "",
        "  ── Diagnostics (iptables FORWARD chain) ──",
        "  " + "\n  ".join(fwd_out.split('\n')),
        "",
        "=" * 70,
        f"  Overall: PASS={pass_c} FAIL={fail_c}",
        "=" * 70,
    ]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
        
    print("\n" + report)
    print(f"\n[*] Text report → {txt_path}")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
verify_connection_failure_reason.py
Correlates OVS logs and ONOS container logs to produce a unified
timeline explaining why the OVS→ONOS OpenFlow handshake failed.
"""
import subprocess
import re

def run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip()
    except Exception as e:
        return "", str(e)

def main():
    print("================================================================================")
    print("  verify_connection_failure_reason.py — OVS + ONOS Log Correlation")
    print("================================================================================\n")

    # 1. ONOS container logs (last 60 lines, grep for OpenFlow and error)
    print("[1] ONOS Container Logs (OpenFlow / Error keywords):")
    out, _ = run("docker logs onos --tail 100 2>&1 | grep -iE 'openflow|6653|connect|disconnect|ERROR|WARN|handshake|of:' | tail -30")
    if out:
        for line in out.split('\n'):
            print(f"  {line}")
    else:
        print("  (No relevant lines found or docker logs unavailable)")
    print()

    # 2. OVS vswitchd logs
    print("[2] OVS vswitchd Logs (controller / connection keywords):")
    out2, _ = run("sudo -n journalctl -u ovs-vswitchd -u openvswitch-switch --no-pager -n 50 2>/dev/null | grep -iE 'controller|connect|6653|error|fail' | tail -20")
    if not out2:
        # Try syslog fallback
        out2, _ = run("sudo -n grep -E 'ovs-vswitchd|openflow|controller|6653' /var/log/syslog 2>/dev/null | tail -20")
    if out2:
        for line in out2.split('\n'):
            print(f"  {line}")
    else:
        print("  (No OVS logs found via journalctl or syslog)")
    print()

    # 3. TCP connectivity check — can the host even reach 127.0.0.1:6653?
    print("[3] TCP Connectivity Check (127.0.0.1:6653):")
    out3, _ = run("timeout 2 bash -c 'echo > /dev/tcp/127.0.0.1/6653' && echo 'OPEN' || echo 'REFUSED/TIMEOUT'")
    print(f"  TCP 127.0.0.1:6653 = {out3 or 'REFUSED'}")
    print()

    # 4. Docker network mode — is ONOS reachable on localhost?
    print("[4] Docker Network Mode for ONOS container:")
    out4, _ = run("docker inspect onos --format '{{.HostConfig.NetworkMode}} | Ports: {{.HostConfig.PortBindings}}' 2>/dev/null")
    print(f"  {out4 or '(docker inspect unavailable)'}")
    print()

    # 5. Check ONOS bound ports inside the container
    print("[5] ONOS Ports inside Docker container:")
    out5, _ = run("docker exec onos ss -tlnp 2>/dev/null | grep -E '6653|8181'")
    if out5:
        for line in out5.split('\n'):
            print(f"  {line}")
    else:
        print("  (Could not exec into container)")
    print()

    # 6. Summary diagnosis
    print("[6] Preliminary Diagnosis:")
    if "OPEN" in out3:
        print("  ✅ TCP port 6653 is reachable. The handshake failure is in OpenFlow negotiation.")
        print("     Check ONOS logs for protocol version mismatch.")
    else:
        print("  ❌ TCP port 6653 is UNREACHABLE from localhost.")
        print("     Root cause: ONOS is NOT listening on 127.0.0.1:6653.")
        print("     ONOS may be bound to a Docker bridge IP, not to 127.0.0.1.")
        print("     Fix: Map Docker port 6653 to 127.0.0.1:6653 in docker-compose.yml.")

if __name__ == "__main__":
    main()

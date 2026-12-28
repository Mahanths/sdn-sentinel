#!/usr/bin/env python3
"""
SDN Sentinel — Experiment Pre-Flight Checklist
Run this script before starting Experiment A or B.
All checks must pass before the experiment should begin.
"""
import subprocess
import sys
import re
import json
import urllib.request
import base64
import os

PASS = "✅"
FAIL = "❌"
WARN = "⚠️"

results = []

def check(name, ok, detail=""):
    status = PASS if ok else FAIL
    results.append((status, name, detail))
    print(f"  {status} {name}" + (f"  ({detail})" if detail else ""))
    return ok

def warn(name, detail=""):
    results.append((WARN, name, detail))
    print(f"  {WARN} {name}" + (f"  ({detail})" if detail else ""))

def onos_get(path):
    req = urllib.request.Request(f"http://localhost:8181/onos/v1/{path}")
    req.add_header("Authorization", "Basic " + base64.b64encode(b"onos:rocks").decode())
    resp = urllib.request.urlopen(req, timeout=5)
    return json.loads(resp.read())

print("=" * 60)
print("  SDN Sentinel — Pre-Flight Checklist")
print("=" * 60)
print()

all_ok = True

# 1. Mininet running
print("[1/10] Mininet Running")
try:
    out = subprocess.check_output("ps ax | grep 'mininet:h1' | grep -v grep", shell=True).decode()
    h1_ok = bool(out.strip())
except Exception:
    h1_ok = False
try:
    out = subprocess.check_output("ps ax | grep 'mininet:h2' | grep -v grep", shell=True).decode()
    h2_ok = bool(out.strip())
except Exception:
    h2_ok = False
all_ok &= check("Mininet running", h1_ok and h2_ok,
                 f"h1={'up' if h1_ok else 'DOWN'}, h2={'up' if h2_ok else 'DOWN'}")
print()

# 2. ONOS connected
print("[2/10] ONOS Connected")
try:
    out = subprocess.check_output("sudo ovs-vsctl show", shell=True).decode()
    connected = "is_connected: true" in out
except Exception:
    connected = False
all_ok &= check("ONOS connected to OVS", connected)
print()

# 3. Security app ACTIVE
print("[3/10] Security App Active")
try:
    app = onos_get("applications/org.sdnsentinel.security")
    app_state = app.get("state", "UNKNOWN")
except Exception as e:
    app_state = f"ERROR: {e}"
all_ok &= check("Security app ACTIVE", app_state == "ACTIVE", app_state)
print()

# 4. Instrumentation enabled
print("[4/10] Instrumentation Enabled")
try:
    cfg = onos_get("configuration/org.sdnsentinel.security.impl.ml.MLPacketProcessorImpl")
    telemetry = cfg.get("org.sdnsentinel.security.impl.ml.MLPacketProcessorImpl", {}).get("telemetryDebugEnabled", "false")
except Exception as e:
    telemetry = f"ERROR: {e}"
all_ok &= check("telemetryDebugEnabled = true", telemetry == "true", f"current={telemetry}")
print()

# 5. Reactive forwarding active
print("[5/10] Reactive Forwarding Active")
try:
    fwd = onos_get("applications/org.onosproject.fwd")
    fwd_state = fwd.get("state", "UNKNOWN")
except Exception:
    fwd_state = "UNKNOWN"
all_ok &= check("Reactive forwarding ACTIVE", fwd_state == "ACTIVE", fwd_state)

try:
    fwd_cfg = onos_get("configuration/org.onosproject.fwd.ReactiveForwarding")
    poo = fwd_cfg.get("org.onosproject.fwd.ReactiveForwarding", {}).get("packetOutOnly", "unknown")
except Exception:
    poo = "unknown"
if poo == "true":
    warn("packetOutOnly = true (Experiment B mode)", "Set to false for Experiment A baseline")
else:
    check("packetOutOnly = false (Experiment A baseline)", True)
print()

# 6. Correct interface selected
print("[6/10] Correct Capture Interface")
try:
    out = subprocess.check_output("sudo ovs-vsctl list-ports s1", shell=True).decode()
    ports = [p.strip() for p in out.split('\n') if p.strip()]
    eth_ports = [p for p in ports if re.match(r's\d+-eth\d+', p)]
except Exception:
    eth_ports = []
all_ok &= check("OVS ports discovered", len(eth_ports) > 0, ", ".join(eth_ports) if eth_ports else "none found")
for p in eth_ports:
    m = re.search(r'eth(\d+)', p)
    if m:
        print(f"       h{m.group(1)} <---> {p}")
print()

# 7. Java CICFlowMeter executable works
print("[7/10] Java CICFlowMeter")
jar = "/home/mahanth-s/CICFlowMeter-master/target/CICFlowMeterV3-0.0.4-SNAPSHOT.jar"
try:
    out = subprocess.check_output(
        f"java -Djava.library.path=/home/mahanth-s/CICFlowMeter-master/jnetpcap/linux/jnetpcap-1.4.r1425 "
        f"-cp {jar} cic.cs.unb.ca.ifm.Cmd",
        shell=True, stderr=subprocess.STDOUT
    ).decode()
    cic_ok = "Please select pcap" in out
except Exception:
    cic_ok = False
all_ok &= check("Java CICFlowMeter executable works", cic_ok)
print()

# 8. PortScan generator verified
print("[8/10] PortScan Generator")
try:
    out = subprocess.check_output(
        "python3 /home/mahanth-s/sdnproject/scripts/attack_replay.py --help",
        shell=True, stderr=subprocess.STDOUT
    ).decode()
    scan_ok = "scan" in out
except Exception:
    scan_ok = False
all_ok &= check("attack_replay.py has 'scan' mode", scan_ok)

try:
    subprocess.check_output("which nmap", shell=True)
    nmap_ok = True
except Exception:
    nmap_ok = False
if nmap_ok:
    check("nmap available", True)
else:
    warn("nmap not found", "attack_replay.py requires nmap for port scanning")
    all_ok = False
print()

# 9. tcpdump available
print("[9/10] tcpdump Available")
try:
    subprocess.check_output("which tcpdump", shell=True)
    tcpdump_ok = True
except Exception:
    tcpdump_ok = False
all_ok &= check("tcpdump available", tcpdump_ok)
print()

# 10. compare_telemetry.py ready
print("[10/10] Telemetry Comparison Tool")
cmp_path = os.path.expanduser(
    "~/.gemini/antigravity-ide/brain/12230b8d-7913-47d2-a21c-8f9499485f39/scratch/compare_telemetry.py"
)
cmp_ok = os.path.isfile(cmp_path)
all_ok &= check("compare_telemetry.py exists", cmp_ok)
print()

# Summary
print("=" * 60)
if all_ok:
    print(f"  {PASS} ALL CHECKS PASSED — Experiment is ready to run.")
else:
    print(f"  {FAIL} SOME CHECKS FAILED — Fix issues before running.")
print("=" * 60)
print()

# Experiment Mode Banner
print("=" * 60)
print("  EXPERIMENT MODE")
print("=" * 60)
print()
print("  Reactive Forwarding:")
if poo == "true":
    print(f"      packetOutOnly = true")
    print()
    print(f"  Expected:")
    print(f"      Experiment B  (forced controller visibility)")
elif poo == "false":
    print(f"      packetOutOnly = false")
    print()
    print(f"  Expected:")
    print(f"      Experiment A  (reactive forwarding baseline)")
else:
    print(f"      packetOutOnly = {poo}")
    print()
    print(f"  Expected:")
    print(f"      UNKNOWN — verify configuration before proceeding")
print()
print("=" * 60)
sys.exit(0 if all_ok else 1)


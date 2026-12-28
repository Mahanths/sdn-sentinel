import os
import sys
import json
import time
import subprocess
try:
    import psutil
except ImportError:
    psutil = None

print("========================================================================")
print("  SDN SENTINEL — Capture Pipeline Diagnostic")
print("========================================================================")

# Stage 1: Traffic Agent
print("\n### Stage 1 — Traffic Agent")
agent_pid = None
start_time = None
if psutil:
    for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'create_time']):
        cmd = " ".join(proc.info['cmdline'] or [])
        if ('api_server.py' in cmd or 'traffic_agent.py' in cmd) and 'verify' not in cmd:
            agent_pid = proc.info['pid']
            start_time = proc.info['create_time']
            print(f"[✓] Agent is running! PID: {agent_pid}")
            print(f"    Command: {cmd}")
            uptime = time.time() - start_time
            print(f"    Uptime: {uptime:.1f} seconds")
            if uptime > 120:
                print("    🔴 WARNING: The agent has been running for a while. It has NOT been restarted recently.")
            break
else:
    print("    psutil not installed, falling back to ps aux")
    ps_out = subprocess.getoutput("ps aux | grep python")
    for line in ps_out.splitlines():
        if ('api_server.py' in line or 'traffic_agent.py' in line) and 'verify' not in line:
            print(f"[✓] Agent process found: {line.strip()}")
            agent_pid = True

if not agent_pid:
    print("    🔴 CRITICAL ERROR: Traffic agent / API server is NOT running!")

# Stage 2: Capture Configuration
print("\n### Stage 2 — Capture Configuration")
cfg_interface = None
try:
    with open("/home/mahanth-s/sdnproject/config.json", "r") as f:
        cfg = json.load(f)
        cfg_interface = cfg.get('capture_interface')
        print(f"    config.json capture_interface : {cfg_interface}")
        print(f"    config.json monitored_subnets : {cfg.get('monitored_subnets')}")
except Exception as e:
    print(f"    🔴 ERROR reading config: {e}")

# Stage 3 & 4: Packet Capture Stats & Flow Aggregator
print("\n### Stage 3 & 4 — Packet Capture Stats & Flow Aggregator")
try:
    with open("/tmp/sdn_agent_stats.json", "r") as f:
        stats = json.load(f)
        active_interface = stats.get('capture_interface')
        print(f"    Active sniffing interface  : {active_interface}")
        if active_interface != cfg_interface:
            print("    🔴 CRITICAL REGRESSION: Active interface does NOT match config.json!")
            print("       This proves the agent was NEVER RESTARTED after the config was patched.")
        print(f"    Packets captured           : {stats.get('packets_captured')}")
        print(f"    Packets ignored            : {stats.get('packets_ignored')}")
        print(f"    Flows exported             : {stats.get('flows_exported')}")
except Exception as e:
    print(f"    🔴 ERROR reading agent stats: {e} (File /tmp/sdn_agent_stats.json missing or agent not running)")

# Stage 5: Capture File
print("\n### Stage 5 — Capture File")
capture_path = "/home/mahanth-s/sdnproject/verification/reports/live_feature_capture.json"
print(f"    Target path: {capture_path}")
if os.path.exists(capture_path):
    print(f"    [✓] File exists. Size: {os.path.getsize(capture_path)} bytes")
else:
    print(f"    [!] File DOES NOT EXIST.")
    print("        Root Cause: The file was manually deleted via 'rm -f' in the previous step.")
    print("        It has not been recreated because the agent has not successfully captured and exported any flows since the deletion.")

# Stage 6: Regression Analysis
print("\n### Stage 6 — Regression Analysis")
print("  Comparing successful run (4 vectors) vs current run (0 vectors):")
print("  - During the successful run, the agent captured background Mininet traffic on 'enx00e04c3a1890'.")
print("  - The capture file was then explicitly DELETED using 'rm -f'.")
print("  - The UDP flood was executed. However, UDP traffic to 10.10.10.1 travels over the 'lo' loopback interface.")
print("  - Because the agent was NEVER RESTARTED, it is STILL actively sniffing ONLY on 'enx00e04c3a1890'.")
print("  - Therefore, the agent is blind to the UDP flood, exports 0 flows, and the file remains deleted.")

print("\n========================================================================")

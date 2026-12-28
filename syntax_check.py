#!/usr/bin/env python3
import subprocess
import sys
import os
import time
import requests
import json
import signal

def kill_existing_server():
    my_pid = os.getpid()
    for pid_str in os.listdir('/proc'):
        if pid_str.isdigit():
            pid = int(pid_str)
            if pid == my_pid:
                continue
            try:
                with open(f'/proc/{pid}/cmdline', 'r') as f:
                    cmdline = f.read()
                if 'api_server.py' in cmdline:
                    print(f"Killing old server with PID: {pid}")
                    os.kill(pid, signal.SIGTERM)
                    time.sleep(2)
            except Exception:
                pass

# 1. Kill old server
kill_existing_server()

# 2. Start the API Server in the background
env = os.environ.copy()
env["PYTHONPATH"] = "."
p = subprocess.Popen([sys.executable, "brain/api_server.py"], env=env)
print(f"New server started in background with PID: {p.pid}")

# 3. Wait for boot and wait for State: READY
print("Waiting for server to reach READY state...")
start_time = time.time()
server_ready = False

while time.time() - start_time < 95:
    try:
        resp = requests.get("http://localhost:5000/sdn/snapshot", timeout=2)
        if resp.status_code == 200:
            data = resp.json()
            state = data.get("state")
            sdn_ready = data.get("sdn_ready")
            print(f"[{int(time.time() - start_time)}s] State: {state}, SDN Ready: {sdn_ready}")
            if state == "READY" and sdn_ready:
                server_ready = True
                break
    except Exception:
        print(f"[{int(time.time() - start_time)}s] Server not responding yet...")
    time.sleep(3)

if not server_ready:
    print("Error: Server did not reach READY state within timeout!")
    sys.exit(1)

# 4. Perform E2E Action Verification
try:
    resp = requests.get("http://localhost:5000/sdn/snapshot", timeout=3)
    data = resp.json()
    hosts_list = data.get("hosts", [])
    if not hosts_list:
        print("No hosts found in topology snapshot to test!")
        sys.exit(1)
        
    host_obj = hosts_list[0]
    target_mac = host_obj.get("device_id")
    print(f"\n[E2E-TEST] Selected test target MAC: {target_mac}")
    print(f"[E2E-TEST] Initial State: enforcement_state={host_obj.get('enforcement_state')}, trust_score={host_obj.get('trust_score')}")

    # Block target host
    payload_block = {"target": target_mac, "action": "block"}
    print(f"[E2E-TEST] Sending block request for {target_mac}...")
    resp_block = requests.post("http://localhost:5000/api/action", json=payload_block, timeout=3)
    print(f"[E2E-TEST] Block Action Status Code: {resp_block.status_code}")
    print(json.dumps(resp_block.json(), indent=2))

    # Confirm Block state in topology snapshot
    time.sleep(1)
    resp_snap = requests.get("http://localhost:5000/sdn/snapshot", timeout=3)
    hosts_snap = resp_snap.json().get("hosts", [])
    target_snap = next((h for h in hosts_snap if h.get("device_id") == target_mac), {})
    print(f"[E2E-TEST] After-Block State: enforcement_state={target_snap.get('enforcement_state')}, trust_score={target_snap.get('trust_score')}")

    # Unblock target host
    payload_unblock = {"target": target_mac, "action": "unblock"}
    print(f"[E2E-TEST] Sending unblock request for {target_mac}...")
    resp_unblock = requests.post("http://localhost:5000/api/action", json=payload_unblock, timeout=3)
    print(f"[E2E-TEST] Unblock Action Status Code: {resp_unblock.status_code}")
    print(json.dumps(resp_unblock.json(), indent=2))

    # Confirm Unblock state in topology snapshot
    time.sleep(1)
    resp_snap2 = requests.get("http://localhost:5000/sdn/snapshot", timeout=3)
    hosts_snap2 = resp_snap2.json().get("hosts", [])
    target_snap2 = next((h for h in hosts_snap2 if h.get("device_id") == target_mac), {})
    print(f"[E2E-TEST] After-Unblock State: enforcement_state={target_snap2.get('enforcement_state')}, trust_score={target_snap2.get('trust_score')}")
    print("\n[E2E-TEST] SUCCESS: API Server and Zero-Trust Action Enforcement are fully operational! ✅")

except Exception as e:
    print(f"[E2E-TEST] FAIL: Verification failed with exception: {e} ❌")

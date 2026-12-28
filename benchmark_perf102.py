import requests
import time
import subprocess
import re
from datetime import datetime

ONOS_URL = "http://localhost:8181/onos/sdnsentinel/command/manual"
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def parse_onos_log_time(time_str):
    """Parse time string like '17:38:16.335' into a datetime object for delta math."""
    try:
        return datetime.strptime(time_str, "%H:%M:%S.%f")
    except Exception:
        return None

def fetch_onos_logs(execution_id):
    """Fetch logs from Karaf for the specific execution ID"""
    try:
        cmd = f'sshpass -p rocks ssh -p 8101 -o StrictHostKeyChecking=no onos@localhost "log:display" | grep "{execution_id}"'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.strip().split('\n')
    except Exception as e:
        print(f"Error fetching logs: {e}")
        return []

def run_pipeline_decomposition():
    print("=== PERF-102 Pipeline Decomposition ===")
    
    # Generate unique command to track in logs
    cmd_id = f"PERF102-{int(time.time())}"
    payload = {
        "operator": "benchmark",
        "ticket": cmd_id,
        "operatorRole": "SECURITY_ADMIN",
        "hostMac": "00:00:00:00:00:01",
        "policyId": "POL-DECOMP-H1",
        "actionProfile": "TOTAL_ISOLATION",
        "meterProfile": "STRICT",
        "commandId": cmd_id
    }
    
    # 1. Measure REST Trip
    print(f"Dispatching REST Command: {cmd_id}")
    rest_start = time.perf_counter()
    response = requests.post(ONOS_URL, auth=ONOS_AUTH, headers=HEADERS, json=payload)
    rest_end = time.perf_counter()
    
    if response.status_code not in [200, 202]:
        print(f"Failed! HTTP {response.status_code}")
        return
        
    data = response.json()
    exec_id = data.get("executionId", "")
    rest_total_ms = (rest_end - rest_start) * 1000
    print(f"HTTP Response Received in {rest_total_ms:.2f} ms")
    
    # 2. Wait for logs to flush to Karaf
    print("Waiting 2 seconds for Karaf logs to flush...")
    time.sleep(2)
    
    # 3. Fetch and parse logs
    print(f"Analyzing internal JVM timings for execution: {exec_id}")
    logs = fetch_onos_logs(exec_id)
    
    events = {}
    for line in logs:
        if not line.strip(): continue
        # Expected format: 17:38:16.335 INFO ...
        parts = line.split(" ", 2)
        if len(parts) >= 3:
            time_val = parse_onos_log_time(parts[0])
            if time_val:
                if "NEW -> NEW" in line:
                    events['start'] = time_val
                elif "NEW -> POLICY_ASSIGNED" in line:
                    events['coordinator'] = time_val
                elif "VALIDATED -> PENDING_INSTALL" in line:
                    events['executor_start'] = time_val
                elif "INSTALLING -> INSTALLED" in line:
                    events['executor_end'] = time_val
                elif "INSTALLED -> VERIFYING" in line:
                    events['verify_start'] = time_val
                elif "VERIFYING -> VERIFIED" in line:
                    events['verify_end'] = time_val
    
    print("\n--- Pipeline Decomposition Results ---")
    print(f"Total REST Trip Time : {rest_total_ms:.2f} ms")
    
    if 'start' in events and 'verify_end' in events:
        total_onos = (events['verify_end'] - events['start']).total_seconds() * 1000
        print(f"Total ONOS JVM Time  : {total_onos:.2f} ms")
        
        if 'coordinator' in events:
            coord = (events['coordinator'] - events['start']).total_seconds() * 1000
            print(f" |- Coordinator Prep : {coord:.2f} ms")
            
        if 'executor_start' in events and 'executor_end' in events:
            exec_time = (events['executor_end'] - events['executor_start']).total_seconds() * 1000
            print(f" |- Hardware Dispatch: {exec_time:.2f} ms")
            
        if 'verify_start' in events and 'verify_end' in events:
            ver_time = (events['verify_end'] - events['verify_start']).total_seconds() * 1000
            print(f" |- Read-Back Verify : {ver_time:.2f} ms")
            
        overhead = rest_total_ms - total_onos
        print(f"\nREST/Network Overhead: {overhead:.2f} ms (Difference between REST Trip and JVM logs)")
    else:
        print("Could not extract complete timings from Karaf logs. Ensure SSH access and log format is correct.")
        print("Raw logs found:")
        for l in logs: print(l)

if __name__ == "__main__":
    run_pipeline_decomposition()

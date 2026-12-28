import requests
import time
import subprocess
from datetime import datetime

ONOS_URL = "http://localhost:8181/onos/sdnsentinel/command/manual"
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def parse_onos_log_time(time_str):
    try:
        return datetime.strptime(time_str, "%H:%M:%S.%f")
    except Exception:
        return None

def fetch_onos_logs(execution_id):
    try:
        cmd = f'sshpass -p rocks ssh -p 8101 -o StrictHostKeyChecking=no onos@localhost "log:display" | grep "{execution_id}"'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.strip().split('\n')
    except Exception as e:
        print(f"Error fetching logs: {e}")
        return []

def run_rollback_characterization():
    print("=== PERF-103 Rollback Characterization ===")
    
    cmd_id = f"PERF103-{int(time.time())}"
    payload = {
        "operator": "benchmark",
        "ticket": cmd_id,
        "operatorRole": "SECURITY_ADMIN",
        "hostMac": "00:00:00:00:01:99", # Intentionally invalid to trigger rollback
        "policyId": "POL-ROLLBACK",
        "actionProfile": "TOTAL_ISOLATION",
        "meterProfile": "STRICT",
        "commandId": cmd_id
    }
    
    print(f"Dispatching REST Command (Triggering Rollback): {cmd_id}")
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
    
    print("Waiting 2 seconds for Karaf logs to flush...")
    time.sleep(2)
    
    print(f"Analyzing internal JVM Rollback timings for execution: {exec_id}")
    logs = fetch_onos_logs(exec_id)
    
    events = {}
    for line in logs:
        if not line.strip(): continue
        parts = line.split(" ", 2)
        if len(parts) >= 3:
            time_val = parse_onos_log_time(parts[0])
            if time_val:
                if "VALIDATED -> ROLLING_BACK" in line:
                    events['rollback_start'] = time_val
                elif "ROLLING_BACK -> ROLLED_BACK" in line:
                    events['flow_deletion'] = time_val
                elif "ROLLED_BACK -> FAILED" in line:
                    events['rollback_complete'] = time_val
    
    print("\n--- Rollback Pipeline Decomposition ---")
    
    if 'rollback_start' in events and 'rollback_complete' in events:
        total_rollback = (events['rollback_complete'] - events['rollback_start']).total_seconds() * 1000
        print(f"Total Rollback Phase Time : {total_rollback:.2f} ms")
        
        if 'flow_deletion' in events:
            flow_del = (events['flow_deletion'] - events['rollback_start']).total_seconds() * 1000
            print(f" |- Delete Flow             : {flow_del:.2f} ms")
            
            ver_delay = (events['rollback_complete'] - events['flow_deletion']).total_seconds() * 1000
            print(f" |- Verification Delay      : {ver_delay:.2f} ms")
    else:
        print("Could not extract rollback timings from Karaf logs.")
        for l in logs: print(l)

if __name__ == "__main__":
    run_rollback_characterization()

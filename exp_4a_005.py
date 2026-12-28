import time
import requests
import json
import os
import collections

ONOS_URL = "http://localhost:8181/onos/v1/hosts"
SENTINEL_URL = "http://localhost:8181/onos/sdnsentinel/hosts"
AUTH = ('onos', 'rocks')
HEADERS = {'Content-Type': 'application/json'}

def get_onos_hosts():
    r = requests.get(ONOS_URL, auth=AUTH)
    return r.json().get('hosts', [])

def get_sentinel_hosts():
    r = requests.get(SENTINEL_URL, auth=AUTH)
    return r.json().get('hosts', [])

def post_onos_host(mac, ip, switch="of:0000000000000001", port="1"):
    payload = {
        "mac": mac,
        "vlan": "None",
        "ipAddresses": [ip],
        "locations": [
            {
                "elementId": switch,
                "port": port
            }
        ]
    }
    r = requests.post(ONOS_URL, json=payload, auth=AUTH, headers=HEADERS)
    r.raise_for_status()

def delete_onos_host(mac, vlan="None"):
    r = requests.delete(f"{ONOS_URL}/{mac}/{vlan}", auth=AUTH)
    r.raise_for_status()

def delete_sentinel_host(mac):
    r = requests.delete(f"http://localhost:8181/api/device/{mac}?purge=true")
    # API might not return 2xx if host not fully persisted or already deleted, so we ignore errors
    pass

def run_experiment():
    print("Starting EXP-4A-005 (Host Discovery & Security Registration Consistency)...")
    
    overall_pass = True
    results = []
    
    for i in range(1, 6):
        print(f"\n--- Run {i} ---")
        run_data = {
            "run": f"Run{i}",
            "onos_pass": False,
            "sentinel_pass": False,
            "duplicate_mac": 0,
            "orphan_hosts": 0,
            "policy_assigned": False,
            "runtime_drift": 0
        }
        
        # 1. Baseline counts
        onos_hosts_before = get_onos_hosts()
        sent_hosts_before = get_sentinel_hosts()
        
        onos_count_before = len(onos_hosts_before)
        sent_count_before = len(sent_hosts_before)
        print(f"Before: ONOS={onos_count_before}, Sentinel={sent_count_before}")
        
        # 2. Inject host
        new_mac = f"00:CC:DD:EE:FF:0{i}"
        new_ip = f"10.10.10.3{i}"
        print(f"Injecting Host -> MAC: {new_mac}, IP: {new_ip}")
        post_onos_host(new_mac, new_ip)
        
        # Wait for sync
        time.sleep(3)
        
        # 3. Read counts
        onos_hosts_after = get_onos_hosts()
        sent_hosts_after = get_sentinel_hosts()
        
        onos_count_after = len(onos_hosts_after)
        sent_count_after = len(sent_hosts_after)
        print(f"After : ONOS={onos_count_after}, Sentinel={sent_count_after}")
        
        # 4. Verify counts
        count_pass = (onos_count_after == onos_count_before + 1)
        if count_pass:
            print("[✅] ONOS host count increased by 1")
            run_data["onos_pass"] = True
        else:
            print(f"[❌] ONOS host count failed to increase by 1 (before={onos_count_before}, after={onos_count_after})")
            overall_pass = False
            
        sent_count_pass = (sent_count_after == sent_count_before + 1)
        if sent_count_pass:
            print("[✅] Sentinel host count increased by 1")
            run_data["sentinel_pass"] = True
        else:
            print(f"[❌] Sentinel host count failed to increase by 1 (before={sent_count_before}, after={sent_count_after})")
            overall_pass = False
            
        # 5. Verify identity consistency
        onos_new = next((h for h in onos_hosts_after if h['mac'] == new_mac), None)
        sent_new = next((h for h in sent_hosts_after if h['mac'] == new_mac), None)
        
        if onos_new and sent_new:
            print("[✅] Host successfully discovered in both stores")
            mac_match = (onos_new['mac'] == sent_new['mac'])
            ip_match = (onos_new['ipAddresses'][0] == sent_new['ip'])
            loc_match = (onos_new['locations'][0]['elementId'] == sent_new['switchId'] and 
                         onos_new['locations'][0]['port'] == sent_new['portNumber'])
            
            if mac_match and ip_match and loc_match:
                print("[✅] Identity properties (MAC, IP, Device ID, Port) are consistent")
            else:
                print("[❌] Identity properties mismatch!")
                overall_pass = False
                
            # 6. Verify policy assignment
            trust = sent_new.get('trustScore', 0)
            policy = sent_new.get('assignedPolicyId', '')
            state = sent_new.get('currentState', '')
            if trust == 100.0 and "POLICY" in policy and state in ["UNKNOWN", "MONITORED"]:
                print(f"[✅] Policy Assignment -> Trust: {trust}, Policy: {policy}, State: {state}")
                run_data["policy_assigned"] = True
            else:
                print(f"[❌] Invalid Policy Assignment -> Trust: {trust}, Policy: {policy}, State: {state}")
                overall_pass = False
        else:
            print("[❌] Failed to find new host in stores")
            overall_pass = False
            
        # 7. Store sync (no missing, no orphans for the newly injected host)
        onos_macs = {h['mac'] for h in onos_hosts_after}
        sent_macs = {h['mac'] for h in sent_hosts_after}
        
        missing_in_sentinel = onos_macs - sent_macs
        if missing_in_sentinel:
            print(f"[❌] Found missing hosts in Sentinel: {missing_in_sentinel}")
            overall_pass = False
            
        orphan_hosts = sent_macs - onos_macs
        run_data["orphan_hosts"] = len(orphan_hosts)
        if orphan_hosts:
            print(f"[❌] Found orphan hosts in Sentinel: {orphan_hosts}")
            overall_pass = False
            
        # Calculate duplicate MACs and IPs in Sentinel
        sent_mac_list = [h['mac'] for h in sent_hosts_after]
        sent_ip_list = [h['ip'] for h in sent_hosts_after if 'ip' in h and h['ip'] != 'Unknown']
        
        duplicate_mac_count = len(sent_mac_list) - len(set(sent_mac_list))
        run_data["duplicate_mac"] = duplicate_mac_count
        if duplicate_mac_count > 0:
            print(f"[❌] Found {duplicate_mac_count} duplicate MAC addresses in Sentinel")
            overall_pass = False
            
        duplicate_ip_count = len(sent_ip_list) - len(set(sent_ip_list))
        if duplicate_ip_count > 0:
            print(f"[❌] Found {duplicate_ip_count} duplicate IP addresses in Sentinel")
            overall_pass = False

        # 8. Runtime Stability
        time.sleep(3)
        onos_hosts_stab = get_onos_hosts()
        sent_hosts_stab = get_sentinel_hosts()
        drift = abs(len(onos_hosts_stab) - onos_count_after) + abs(len(sent_hosts_stab) - sent_count_after)
        run_data["runtime_drift"] = drift
        if drift == 0:
            print("[✅] Runtime Stability: Counts remained identical after sleep")
        else:
            print(f"[❌] Runtime Stability Failed (drift={drift})")
            overall_pass = False
            
        # 9. Cleanup Injected Host
        print(f"Cleaning up injected host {new_mac}...")
        try:
            delete_onos_host(new_mac)
            delete_sentinel_host(new_mac)
            time.sleep(1) # wait for deletion to sync
        except Exception as e:
            print(f"Failed to delete host from ONOS/Sentinel: {e}")
            
        results.append(run_data)
            
    os.makedirs("experiments/EXP-4A-005", exist_ok=True)
    with open("experiments/EXP-4A-005/verdict.md", "w") as f:
        f.write("# EXP-4A-005 Verdict\n\n")
        f.write(f"**Verdict:** {'PASS' if overall_pass else 'FAIL'}\n\n")
        
        f.write("Host registration was validated using ONOS REST host injection to exercise the HostContextManager registration pipeline. This experiment validates controller-side registration consistency, not dataplane learning behavior.\n\n")
        
        f.write("| Metric | Run1 | Run2 | Run3 | Run4 | Run5 |\n")
        f.write("| --- | --- | --- | --- | --- | --- |\n")
        
        f.write("| ONOS Hosts | ")
        f.write(" | ".join(["✓" if r["onos_pass"] else "❌" for r in results]) + " |\n")
        
        f.write("| Sentinel Hosts | ")
        f.write(" | ".join(["✓" if r["sentinel_pass"] else "❌" for r in results]) + " |\n")
        
        f.write("| Duplicate MAC | ")
        f.write(" | ".join([str(r["duplicate_mac"]) for r in results]) + " |\n")
        
        f.write("| Orphan Hosts | ")
        f.write(" | ".join([str(r["orphan_hosts"]) for r in results]) + " |\n")
        
        f.write("| Policy Assigned | ")
        f.write(" | ".join(["✓" if r["policy_assigned"] else "❌" for r in results]) + " |\n")
        
        f.write("| Runtime Drift | ")
        f.write(" | ".join([str(r["runtime_drift"]) for r in results]) + " |\n")

if __name__ == "__main__":
    run_experiment()

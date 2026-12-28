#!/usr/bin/env python3
import time
import subprocess
import requests
import sys
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

AUTH = ("onos", "rocks")
IP_TO_MAC = {
    "10.0.0.1": "00:00:00:00:00:01",
    "10.0.0.2": "00:00:00:00:00:02",
    "10.0.0.3": "00:00:00:00:00:03",
}

def get_mn_pid(host):
    try:
        out = subprocess.check_output(f"ps ax | grep 'mininet:{host}$' | grep -v grep | awk '{{print $1}}'", shell=True)
        pid = out.decode().strip()
        if not pid:
            return None
        return pid
    except Exception:
        return None

def run_command(host, cmd, bg=False):
    pid = get_mn_pid(host)
    if not pid:
        logger.error(f"Cannot find mininet pid for {host}")
        return None
    full_cmd = ["sudo", "mnexec", "-a", pid] + cmd.split()
    if bg:
        return subprocess.Popen(full_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        return subprocess.run(full_cmd, capture_output=True, text=True)

def get_host_state(ip):
    mac = IP_TO_MAC.get(ip)
    if not mac: return None
    try:
        resp = requests.get(f"http://localhost:8181/onos/sdnsentinel/hosts/{mac}/None", auth=AUTH, timeout=2)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        # Avoid spamming
        return None

def verify_ovs_flow(src_ip, dst_ip, action="drop"):
    try:
        out = subprocess.check_output("sudo -n ovs-ofctl dump-flows s1", shell=True).decode()
        for line in out.splitlines():
            if src_ip in line and dst_ip in line and action in line:
                return True
        return False
    except Exception:
        return False

def experiment_1_attack_blocking():
    logger.info("=== EXPERIMENT 1: ML Detection & Blocking Verification ===")
    logger.info("Starting hping3 DoS attack from h1 (10.0.0.1) to h2 (10.0.0.2) port 80...")
    
    srv = run_command("h2", "python3 -m http.server 80", bg=True)
    time.sleep(1)
    
    # Attack: flood of SYN packets
    atk = run_command("h1", "hping3 -c 10000 -k -i u100 -S -p 80 10.0.0.2", bg=True)
    
    logger.info("Waiting for pipeline evaluation (extraction -> ML -> Trust -> Policy)...")
    success = False
    for i in range(25):
        time.sleep(2)
        host = get_host_state("10.0.0.1")
        if host:
            logger.info(f"Host 10.0.0.1 - Trust: {host.get('trustScore')}, Policy: {host.get('assignedPolicyId')}")
            if host.get("assignedPolicyId") == "POLICY_BLOCKED":
                logger.info("ONOS API confirms POLICY_BLOCKED.")
                if verify_ovs_flow("10.0.0.1", "10.0.0.2", "drop"):
                    logger.info("✅ SUCCESS: OVS drop flow actively installed and verified!")
                    success = True
                    break
    
    if atk: atk.terminate()
    if srv: srv.terminate()
    return success

def experiment_2_false_positive():
    logger.info("=== EXPERIMENT 2: False Positive Validation ===")
    logger.info("Generating benign HTTP traffic from h1 to h3 (10.0.0.3)...")
    
    srv = run_command("h3", "python3 -m http.server 8080", bg=True)
    time.sleep(1)
    
    for _ in range(5):
        run_command("h1", "curl -s --connect-timeout 1 http://10.0.0.3:8080")
        time.sleep(1)
        
    host = get_host_state("10.0.0.1")
    if srv: srv.terminate()
    
    if host:
        logger.info(f"Host 10.0.0.1 - Trust: {host.get('trustScore')}, Policy: {host.get('assignedPolicyId')}")
        if host.get("trustScore", 0) >= 90 and host.get("assignedPolicyId") == "POLICY_DEFAULT_MONITORED":
            logger.info("✅ SUCCESS: Benign traffic allowed without trust penalty!")
            return True
            
    logger.error("❌ FAILED: False Positive detected or host not found.")
    return False

def experiment_3_trust_decay():
    logger.info("=== EXPERIMENT 3: Trust Decay Verification ===")
    logger.info("Injecting short bursts of anomalies to monitor Trust Decay math...")
    # Using h2 to h3 to have a fresh trust state
    srv = run_command("h3", "python3 -m http.server 8081", bg=True)
    time.sleep(1)
    
    trust_scores = []
    for _ in range(3):
        atk = run_command("h2", "hping3 -c 300 -k -i u100 -S -p 8081 10.0.0.3", bg=True)
        time.sleep(4)
        if atk: atk.terminate()
        
        host = get_host_state("10.0.0.2")
        if host:
            trust_scores.append(host.get('trustScore'))
            logger.info(f"Current Trust (10.0.0.2): {host.get('trustScore')}")
            
    if srv: srv.terminate()
    
    if len(trust_scores) >= 2 and all(trust_scores[i] < trust_scores[i-1] for i in range(1, len(trust_scores))):
        logger.info("✅ SUCCESS: Trust effectively decays incrementally!")
        return True
    
    logger.error("❌ FAILED: Trust did not decay properly.")
    return False

if __name__ == "__main__":
    if not get_mn_pid("h1"):
        logger.error("Mininet is not running.")
        sys.exit(1)
        
    logger.info("Starting End-to-End Verification...")
    e1 = experiment_1_attack_blocking()
    time.sleep(5)
    e2 = experiment_2_false_positive()
    time.sleep(5)
    e3 = experiment_3_trust_decay()
    
    if e1 and e2 and e3:
        logger.info("🎉 All critical security experiments passed!")
    else:
        logger.error("⚠️ Some experiments failed. Check logs.")

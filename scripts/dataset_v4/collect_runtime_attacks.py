import os
import subprocess
import time
import logging
import random
import pandas as pd

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

JAR_PATH = "/home/mahanth-s/sdnproject/telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar"

# The output paths will vary depending on the attack
def get_paths(attack_name, family):
    raw = f"/home/mahanth-s/sdnproject/data/dataset_v4/runtime/attacks/{family}/runtime_{attack_name}_raw.csv"
    clean = f"/home/mahanth-s/sdnproject/data/dataset_v4/runtime/attacks/{family}/runtime_{attack_name}.csv"
    os.makedirs(os.path.dirname(raw), exist_ok=True)
    return raw, clean

def run_command(cmd, wait=True):
    if wait:
        return subprocess.run(cmd, shell=True, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        return subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def get_pid(node_name):
    try:
        pid = subprocess.check_output(f"ps aux | grep 'mininet:{node_name}' | grep -v grep | awk '{{print $2}}'", shell=True).decode().strip()
        if not pid: return None
        return pid.split('\n')[0]
    except Exception:
        return None

def run_mn_command(node_name, cmd, bg=False):
    pid = get_pid(node_name)
    if not pid: return None
    full_cmd = f"sudo mnexec -a {pid} bash -c '{cmd}'"
    if bg:
        return subprocess.Popen(full_cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        return subprocess.run(full_cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def start_mininet():
    logger.info("Cleaning up old environments...")
    subprocess.run("sudo mn -c", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    
    logger.info("Starting Mininet in background (Tree, depth 2, fanout 2)...")
    mn_proc = run_command("sudo mn --topo tree,depth=2,fanout=2 --mac", wait=False)
    time.sleep(8)
    
    run_command("sudo /home/mahanth-s/sdnproject/scripts/setup_mirror.sh", wait=True)
    time.sleep(2)
    
    logger.info("Starting background servers (HTTP, iperf3) on h3, h4...")
    run_mn_command("h3", "python3 -m http.server 80 &", bg=True)
    run_mn_command("h4", "python3 -m http.server 80 &", bg=True)
    
    time.sleep(2)
    return mn_proc

def start_telemetry(csv_out):
    if os.path.exists(csv_out):
        os.remove(csv_out)
        
    logger.info(f"Starting Java Telemetry Service with CSV Dump to {csv_out}")
    cmd = f"sudo java -jar {JAR_PATH} --interface mirror0 --dump-features --csv-out {csv_out}"
    proc = run_command(cmd, wait=False)
    time.sleep(5)
    return proc

def generate_attack(attack_cmd, duration, attack_name, family):
    raw_csv, clean_csv = get_paths(attack_name, family)
    telem_proc = start_telemetry(raw_csv)
    
    logger.info(f"Generating {attack_name} ({family}) for {duration} seconds...")
    p1 = run_mn_command("h1", attack_cmd, bg=True)
    time.sleep(duration)
    
    if p1: p1.terminate()
    run_mn_command("h1", "pkill -f hping3")
    run_mn_command("h1", "pkill -f nmap")
    
    logger.info("Waiting for flow timeouts (idle timeout = 2s)...")
    time.sleep(5)
    
    telem_proc.terminate()
    run_command("sudo pkill -f telemetry-service", wait=False)
    time.sleep(2)
    
    # Label
    logger.info(f"Cleaning CSV and adding labels -> {clean_csv}")
    if os.path.exists(raw_csv):
        try:
            df = pd.read_csv(raw_csv, on_bad_lines='skip')
            df['Label'] = 'ATTACK'
            df['Attack_Family'] = family
            df['Capture_ID'] = 'RUNTIME_MININET'
            df['Attack_Name'] = attack_name
            df.to_csv(clean_csv, index=False)
            logger.info(f"Saved {len(df)} {attack_name} flows to {clean_csv}")
        except Exception as e:
            logger.error(f"Failed to label data: {e}")

def main():
    logger.info("Stopping systemd telemetry service if running...")
    run_command("sudo systemctl stop telemetry-service", wait=True)
    
    mn_proc = start_mininet()
    try:
        # DDOS SYN
        generate_attack("hping3 -c 1000 -k -i u100 -S -p 80 10.0.0.3", 10, "SYN_FLOOD", "syn")
        
        # DDOS UDP
        generate_attack("hping3 -c 1000 -k -i u100 --udp -p 80 10.0.0.3", 10, "UDP_FLOOD", "udp")
        
        # DDOS ICMP
        generate_attack("hping3 -c 1000 -k -i u100 -1 10.0.0.3", 10, "ICMP_FLOOD", "icmp")
        
        # NMAP SYN Scan
        generate_attack("nmap -sS -p 1-1000 10.0.0.4", 10, "NMAP_SYN_SCAN", "scans")
        
    finally:
        logger.info("Shutting down Mininet...")
        run_command("sudo pkill -f 'mininet'", wait=False)
        logger.info("Done.")

if __name__ == "__main__":
    main()

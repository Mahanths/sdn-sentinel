import os
import subprocess
import time
import logging
import random
import pandas as pd

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

JAR_PATH = "/home/mahanth-s/sdnproject/telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar"
CSV_OUT = "/home/mahanth-s/sdnproject/data/dataset_v4/runtime/benign/runtime_benign_raw.csv"
CLEAN_CSV = "/home/mahanth-s/sdnproject/data/dataset_v4/runtime/benign/runtime_benign.csv"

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
    
    # The tree topo depth=2 fanout=2 gives us h1, h2, h3, h4, and s1, s2, s3.
    # Telemetry expects mirror0 on s1.
    run_command("sudo /home/mahanth-s/sdnproject/scripts/setup_mirror.sh", wait=True)
    time.sleep(2)
    
    # Start background servers
    logger.info("Starting background servers (HTTP, iperf3) on h3, h4...")
    run_mn_command("h3", "python3 -m http.server 80 &", bg=True)
    run_mn_command("h4", "python3 -m http.server 80 &", bg=True)
    run_mn_command("h3", "iperf3 -s &", bg=True)
    run_mn_command("h4", "iperf3 -s &", bg=True)
    run_mn_command("h3", "iperf3 -s -p 5202 &", bg=True)
    
    # Generate 100MB dummy file for downloads
    run_mn_command("h3", "dd if=/dev/urandom of=large_file.bin bs=1M count=100")
    run_mn_command("h4", "dd if=/dev/urandom of=large_file.bin bs=1M count=100")
    
    time.sleep(2)
    return mn_proc

def start_telemetry():
    if os.path.exists(CSV_OUT):
        os.remove(CSV_OUT)
        
    logger.info(f"Starting Java Telemetry Service with CSV Dump to {CSV_OUT}")
    cmd = f"sudo java -jar {JAR_PATH} --interface mirror0 --dump-features --csv-out {CSV_OUT}"
    proc = run_command(cmd, wait=False)
    time.sleep(5)
    return proc

def generate_benign_traffic():
    hosts = ['h1', 'h2']
    targets = ['10.0.0.3', '10.0.0.4'] # IPs of h3 and h4
    
    logger.info("Generating Diverse Benign Traffic for 60 seconds...")
    end_time = time.time() + 60
    
    while time.time() < end_time:
        src = random.choice(hosts)
        dst = random.choice(targets)
        
        action = random.choices(
            ['ping', 'curl_small', 'curl_large', 'iperf_tcp', 'iperf_udp'],
            weights=[0.3, 0.3, 0.1, 0.2, 0.1]
        )[0]
        
        if action == 'ping':
            count = random.randint(3, 15)
            interval = round(random.uniform(0.1, 1.0), 1)
            logger.info(f"[{src}] ping {dst} count={count} i={interval}")
            run_mn_command(src, f"ping -c {count} -i {interval} {dst}", bg=True)
            
        elif action == 'curl_small':
            logger.info(f"[{src}] HTTP GET {dst}")
            run_mn_command(src, f"curl -s http://{dst}/ > /dev/null", bg=True)
            
        elif action == 'curl_large':
            logger.info(f"[{src}] Large Download {dst}")
            run_mn_command(src, f"curl -s http://{dst}/large_file.bin > /dev/null", bg=True)
            
        elif action == 'iperf_tcp':
            duration = random.randint(2, 5)
            logger.info(f"[{src}] iperf3 TCP to {dst} ({duration}s)")
            run_mn_command(src, f"iperf3 -c {dst} -t {duration}", bg=True)
            
        elif action == 'iperf_udp':
            duration = random.randint(2, 5)
            bw = random.choice(['1M', '10M'])
            logger.info(f"[{src}] iperf3 UDP to {dst} ({duration}s, {bw})")
            run_mn_command(src, f"iperf3 -c {dst} -u -b {bw} -t {duration} -p 5202", bg=True)
            
        time.sleep(random.uniform(0.5, 2.0))
        
    logger.info("Traffic generation completed. Waiting for flow timeouts (idle timeout = 2s)...")
    time.sleep(5)

def clean_and_label():
    logger.info(f"Cleaning CSV and adding labels -> {CLEAN_CSV}")
    if not os.path.exists(CSV_OUT):
        logger.error(f"Failed to find {CSV_OUT}")
        return
        
    try:
        df = pd.read_csv(CSV_OUT, on_bad_lines='skip')
        df['Label'] = 'BENIGN'
        df['Attack_Family'] = 'BENIGN'
        df['Capture_ID'] = 'RUNTIME_MININET'
        df['Attack_Name'] = 'None'
        df.to_csv(CLEAN_CSV, index=False)
        logger.info(f"Saved {len(df)} benign runtime flows to {CLEAN_CSV}")
    except Exception as e:
        logger.error(f"Failed to label data: {e}")

def main():
    logger.info("Stopping systemd telemetry service if running...")
    run_command("sudo systemctl stop telemetry-service", wait=True)
    
    mn_proc = start_mininet()
    try:
        telem_proc = start_telemetry()
        generate_benign_traffic()
        
        telem_proc.terminate()
        run_command("sudo pkill -f telemetry-service", wait=False)
        time.sleep(2)
        
        clean_and_label()
    finally:
        logger.info("Shutting down Mininet...")
        run_command("sudo pkill -f 'mininet'", wait=False)
        logger.info("Done.")

if __name__ == "__main__":
    main()

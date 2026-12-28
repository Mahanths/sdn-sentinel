import os
import subprocess
import time
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

JAR_PATH = "/home/mahanth-s/sdnproject/telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar"

def run_command(cmd, wait=True):
    logger.info(f"Running: {cmd}")
    if wait:
        return subprocess.run(cmd, shell=True, check=False)
    else:
        return subprocess.Popen(cmd, shell=True)

def get_pid(node_name):
    try:
        pid = subprocess.check_output(f"ps aux | grep 'mininet:{node_name}' | grep -v grep | awk '{{print $2}}'", shell=True).decode().strip()
        if not pid:
            return None
        return pid.split('\n')[0]
    except Exception:
        return None

def run_mn_command(node_name, cmd, bg=False):
    pid = get_pid(node_name)
    if not pid:
        logger.error(f"Could not find PID for Mininet node {node_name}")
        return None
    full_cmd = f"sudo mnexec -a {pid} bash -c '{cmd}'"
    logger.info(f"Mininet {node_name}: {cmd}")
    if bg:
        return subprocess.Popen(full_cmd, shell=True)
    else:
        return subprocess.run(full_cmd, shell=True)

def start_mininet():
    run_command("sudo mn -c", wait=True)
    logger.info("Starting Mininet in background...")
    # Removing remote controller requirement; use default learning switch to ensure pings work reliably
    mn_proc = run_command("sudo mn --topo single,3 --mac > /tmp/mn_startup.txt 2>&1", wait=False)
    time.sleep(5)
    run_command("sudo /home/mahanth-s/sdnproject/scripts/setup_mirror.sh", wait=True)
    
    # Wait for mirror0 to appear
    logger.info("Waiting for mirror0 interface to appear...")
    found = False
    for i in range(10):
        try:
            out = subprocess.check_output("ip link show mirror0", shell=True, stderr=subprocess.STDOUT)
            found = True
            break
        except subprocess.CalledProcessError:
            time.sleep(1)
            
    if not found:
        raise RuntimeError("mirror0 was not created. Aborting verification.")
    else:
        logger.info("mirror0 found.")
        
    logger.info("--- DIAGNOSTICS: OVS Interface/Port ---")
    run_command("sudo ovs-vsctl list port mirror0", wait=True)
    run_command("sudo ovs-vsctl list interface mirror0", wait=True)
    run_command("sudo ovs-vsctl get Interface mirror0 ofport", wait=True)
    run_command("sudo ovs-vsctl get Interface mirror0 link_state", wait=True)
    
    # Start web server on h3 so curl doesn't fail immediately
    run_mn_command("h3", "python3 -m http.server 8080 > /dev/null 2>&1", bg=True)
    time.sleep(1)
    
    # TCPDump test
    logger.info("--- DIAGNOSTICS: TCPDump Check ---")
    tcpdump = run_command("sudo tcpdump -i mirror0 -n -c 2 icmp > /tmp/tcpdump_probe.txt 2>&1", wait=False)
    time.sleep(1)
    run_mn_command("h1", "ping -c 1 10.0.0.2", bg=False)
    
    try:
        ret = tcpdump.wait(timeout=5)
    except subprocess.TimeoutExpired:
        tcpdump.terminate()
        run_command("cat /tmp/tcpdump_probe.txt", wait=True)
        raise RuntimeError("TCPDump did not capture packets. The mirror is not receiving traffic. Aborting verification.")
    
    return mn_proc

def start_telemetry(csv_out):
    logger.info(f"Starting Java Telemetry Service with CSV Dump to {csv_out}")
    # Use .txt to avoid mn -c deleting *.log
    cmd = f"sudo java -jar {JAR_PATH} --interface mirror0 --dump-features --csv-out {csv_out} > /tmp/telemetry-service-debug.txt 2>&1"
    proc = run_command(cmd, wait=False)
    time.sleep(5) # Wait for startup
    
    logger.info("--- DIAGNOSTICS: Telemetry Process ---")
    run_command("ps -ef | grep telemetry-service | grep -v grep", wait=True)
    
    return proc

def collect_benign():
    csv_file = "/tmp/live_benign.csv"
    if os.path.exists(csv_file):
        os.remove(csv_file)
        
    telem_proc = start_telemetry(csv_file)
    
    logger.info("Generating Benign HTTP Traffic...")
    run_mn_command("h1", "for i in {1..50}; do curl -s --connect-timeout 1 http://10.0.0.3:8080 > /dev/null; sleep 0.1; done", bg=False)
    
    logger.info("Generating Benign Ping Traffic...")
    run_mn_command("h1", "ping -c 50 -i 0.1 10.0.0.3", bg=False)
    
    logger.info("Generating Benign DNS Traffic...")
    run_mn_command("h1", "for i in {1..20}; do nslookup google.com 8.8.8.8 > /dev/null; sleep 0.2; done", bg=False)
    
    logger.info("Generating Benign SSH Traffic...")
    # Start SSH server on h2, connect from h1 and execute some commands
    run_mn_command("h2", "/usr/sbin/sshd -p 22", bg=True)
    time.sleep(1)
    run_mn_command("h1", "for i in {1..5}; do sshpass -p 'mininet' ssh -o StrictHostKeyChecking=no mininet@10.0.0.2 'ls -la; sleep 1; echo done' > /dev/null; sleep 0.5; done", bg=False)
    
    logger.info("Waiting for flow timeout (idle timeout = 2s)...")
    time.sleep(4)
    
    telem_proc.terminate()
    run_command("sudo pkill -f telemetry-service", wait=False)
    time.sleep(2)
    return csv_file

def collect_attack():
    csv_file = "/tmp/live_attack.csv"
    if os.path.exists(csv_file):
        os.remove(csv_file)
        
    telem_proc = start_telemetry(csv_file)
    
    logger.info("Generating DoS SYN Flood...")
    p1 = run_mn_command("h1", "hping3 -c 5000 -k -i u100 -S -p 80 10.0.0.2", bg=True)
    if p1: p1.wait()
    time.sleep(3)
    
    logger.info("Generating UDP Flood...")
    p2 = run_mn_command("h1", "hping3 -c 5000 -k -i u100 --udp -p 80 10.0.0.2", bg=True)
    if p2: p2.wait()
    time.sleep(3)
    
    logger.info("Generating Port Scan...")
    p3 = run_mn_command("h1", "nmap -sS -p 1-1000 -T4 10.0.0.2", bg=True)
    if p3: p3.wait()
    time.sleep(3)
    
    logger.info("Waiting for flow timeout...")
    time.sleep(4)
    
    telem_proc.terminate()
    run_command("sudo pkill -f telemetry-service", wait=False)
    time.sleep(2)
    return csv_file

def main():
    logger.info("Stopping systemd telemetry service if running...")
    run_command("sudo systemctl stop telemetry-service", wait=True)
    
    mn_proc = start_mininet()
    
    try:
        benign_csv = collect_benign()
        logger.info(f"Benign capture complete: {benign_csv}")
        
        attack_csv = collect_attack()
        logger.info(f"Attack capture complete: {attack_csv}")
    finally:
        logger.info("Shutting down Mininet...")
        run_command("sudo pkill -f 'mininet'", wait=False)
        # TEMPORARILY DISABLED for diagnostics: run_command("sudo mn -c", wait=True)
        logger.info("Done.")

if __name__ == "__main__":
    main()

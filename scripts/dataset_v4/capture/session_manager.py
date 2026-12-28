import os
import subprocess
import time
import logging
import json
from datetime import datetime

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

JAR_PATH = "/home/mahanth-s/sdnproject/telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar"
BASE_DIR = "/home/mahanth-s/sdnproject/data/dataset_v4/runtime"

def run_command(cmd, wait=True):
    if wait:
        return subprocess.run(cmd, shell=True, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        return subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

class SessionManager:
    def __init__(self, session_type="benign", topology="tree,depth=2,fanout=2"):
        self.session_type = session_type
        self.topology = topology
        
        # Determine session ID
        self.session_dir_base = os.path.join(BASE_DIR, self.session_type)
        os.makedirs(self.session_dir_base, exist_ok=True)
        
        existing = [d for d in os.listdir(self.session_dir_base) if d.startswith("session_")]
        next_id = len(existing) + 1
        self.session_id = f"session_{next_id:03d}"
        self.session_dir = os.path.join(self.session_dir_base, self.session_id)
        os.makedirs(self.session_dir, exist_ok=True)
        
        self.raw_csv = os.path.join(self.session_dir, "raw.csv")
        self.metadata_file = os.path.join(self.session_dir, "metadata.json")
        
        self.metadata = {
            "session_id": self.session_id,
            "session_type": self.session_type,
            "topology": self.topology,
            "date": datetime.utcnow().isoformat() + "Z"
        }
        
    def start_mininet(self):
        logger.info(f"[{self.session_id}] Cleaning old environments...")
        run_command("sudo systemctl stop telemetry-service")
        run_command("sudo pkill -f telemetry-service")
        run_command("sudo mn -c")
        
        logger.info(f"[{self.session_id}] Starting Mininet topo: {self.topology}")
        self.mn_proc = run_command(f"sudo mn --topo {self.topology} --mac", wait=False)
        time.sleep(8)
        
        run_command("sudo /home/mahanth-s/sdnproject/scripts/setup_mirror.sh", wait=True)
        time.sleep(2)
        
    def start_telemetry(self):
        if os.path.exists(self.raw_csv):
            os.remove(self.raw_csv)
            
        logger.info(f"[{self.session_id}] Starting Telemetry -> {self.raw_csv}")
        cmd = f"sudo java -jar {JAR_PATH} --interface mirror0 --dump-features --csv-out {self.raw_csv}"
        self.telem_proc = run_command(cmd, wait=False)
        time.sleep(5)
        
    def end_session(self, metadata_update=None):
        if metadata_update:
            self.metadata.update(metadata_update)
            
        logger.info(f"[{self.session_id}] Waiting 5s for flow idle timeouts to flush...")
        time.sleep(5)
        
        logger.info(f"[{self.session_id}] Shutting down...")
        self.telem_proc.terminate()
        run_command("sudo pkill -f telemetry-service")
        run_command("sudo pkill -f mininet")
        time.sleep(2)
        
        with open(self.metadata_file, "w") as f:
            json.dump(self.metadata, f, indent=4)
            
        logger.info(f"[{self.session_id}] Session saved to {self.session_dir}")


#!/usr/bin/env python3
import time
import subprocess
import random
import threading
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

class MininetTrafficGen:
    def __init__(self):
        self.hosts = ["h1", "h2"]
        self.running = True

    def get_mn_pid(self, host):
        """Fetch the bash PID of a mininet host namespace."""
        try:
            out = subprocess.check_output(f"ps ax | grep 'mininet:{host}$' | grep -v grep | awk '{{print $1}}'", shell=True)
            pid = out.decode().strip()
            if not pid:
                raise ValueError("PID not found")
            return pid
        except Exception as e:
            logger.error(f"Could not find PID for {host}: {e}")
            return None

    def run_command(self, host, cmd):
        """Phase 7.1: Robust command execution for discovery triggers."""
        pid = self.get_mn_pid(host)
        if not pid: return
        try:
            # Direct sudo mnexec execution
            subprocess.run(["sudo", "mnexec", "-a", pid] + cmd.split(), capture_output=True, text=True, timeout=5)
        except Exception as e:
            logger.debug(f"Failed to run on {host}: {e}")

    def forced_discovery(self):
        """Hardened host discovery trigger (Phase 7.1)."""
        logger.info("📡 [SDN-DISCOVERY] Triggering forced ONOS host discovery...")
        
        # 1. ARP Flood
        for src in self.hosts:
            logger.info(f"⚡ [DISCOVERY] ARP Flood from {src}")
            self.run_command(src, "arping -c 2 -I eth0 10.0.0.255")

        # 2. PingAll simulation
        for src in self.hosts:
            for dst in self.hosts:
                if src == dst: continue
                dst_ip = "10.0.0." + dst[1]
                logger.info(f"🛰️ [DISCOVERY] Ping: {src} -> {dst}")
                self.run_command(src, f"ping -c 1 -W 1 {dst_ip}")

        # 3. HTTP Burst
        for src in self.hosts:
            logger.info(f"🌐 [DISCOVERY] HTTP Burst from {src}")
            self.run_command(src, "curl -s --connect-timeout 1 10.0.0.1")

        logger.info("✅ [SDN-DISCOVERY] Discovery sequence complete.")

    def background_iperf(self):
        """Simulate persistent background traffic."""
        logger.info("🚀 Starting persistent background iperf3 flows...")
        while self.running:
            src = random.choice(self.hosts)
            dst = random.choice([h for h in self.hosts if h != src])
            src_pid = self.get_mn_pid(src)
            dst_pid = self.get_mn_pid(dst)
            if not src_pid or not dst_pid:
                time.sleep(1)
                continue
            subprocess.Popen(["sudo", "mnexec", "-a", dst_pid, "iperf3", "-s", "-1"], stdout=subprocess.DEVNULL)
            time.sleep(1)
            logger.info(f"📊 [TRAFFIC] iperf3: {src} -> {dst}")
            subprocess.run(["sudo", "mnexec", "-a", src_pid, "iperf3", "-c", "10.0.0." + dst[1], "-t", "5"], stdout=subprocess.DEVNULL)
            time.sleep(random.randint(5, 15))

    def bursty_traffic(self):
        """Simulate ICMP and HTTP bursts."""
        logger.info("🚀 Starting bursty ICMP/HTTP traffic...")
        while self.running:
            src = random.choice(self.hosts)
            dst = random.choice([h for h in self.hosts if h != src])
            dst_ip = "10.0.0." + dst[1]
            pid = self.get_mn_pid(src)
            if not pid:
                time.sleep(1)
                continue
            mode = random.choice(["ping", "curl"])
            if mode == "ping":
                logger.info(f"🛰️ [BURST] Ping: {src} -> {dst}")
                subprocess.run(["sudo", "mnexec", "-a", pid, "ping", "-c", "3", dst_ip], stdout=subprocess.DEVNULL)
            else:
                logger.info(f"🌐 [BURST] HTTP: {src} -> {dst}")
                subprocess.run(["sudo", "mnexec", "-a", pid, "curl", "-s", "--connect-timeout", "2", dst_ip], stdout=subprocess.DEVNULL)
            time.sleep(random.randint(2, 8))

    def idle_simulation(self):
        """Simulate dormant host periods."""
        while self.running:
            silent_host = random.choice(self.hosts)
            logger.info(f"💤 [IDLE] Host {silent_host} entering dormant period...")
            time.sleep(30)
            logger.info(f"⏰ [IDLE] Host {silent_host} waking up...")
            time.sleep(60)

    def icmp_loop(self):
        """Continuous ICMP to keep ONOS host discovery warm (Phase 7.1)."""
        logger.info("🚀 Starting persistent ICMP warm-up loop...")
        while self.running:
            for src in self.hosts:
                pid = self.get_mn_pid(src)
                if not pid: continue
                for dst in self.hosts:
                    if src == dst: continue
                    dst_ip = "10.0.0." + dst[1]
                    subprocess.run(["sudo", "mnexec", "-a", pid, "ping", "-c", "1", "-W", "1", dst_ip], stdout=subprocess.DEVNULL)
            time.sleep(2)

    def start(self):
        # Phase 7.1: Run discovery first
        self.forced_discovery()
        
        self.threads = [
            threading.Thread(target=self.background_iperf, daemon=True),
            threading.Thread(target=self.bursty_traffic, daemon=True),
            threading.Thread(target=self.idle_simulation, daemon=True),
            threading.Thread(target=self.icmp_loop, daemon=True)
        ]
        for t in self.threads: t.start()
        
        logger.info("⚡ [WATCHDOG] Traffic generation watchdog active.")
        try:
            while self.running:
                dead_threads = [t for t in self.threads if not t.is_alive()]
                if dead_threads:
                    logger.warning(f"⚠️ [WATCHDOG] {len(dead_threads)} traffic threads died! Restarting...")
                    self.running = False
                    time.sleep(1)
                    self.running = True
                    self.start()
                    return
                time.sleep(5)
        except KeyboardInterrupt:
            self.running = False
            logger.info("Stopping traffic generation...")

if __name__ == "__main__":
    gen = MininetTrafficGen()
    gen.start()

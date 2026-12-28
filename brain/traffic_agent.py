#!/usr/bin/env python3
"""
SDN Sentinel Traffic Agent V4 — Lightweight Packet Forensics (Phase 5)

Responsibility:
- Sniffs packets from mirror0
- Extracts raw packet metadata
- Generates a unique FlowID matching the Java Telemetry Service
- Writes packet counts and metadata to packet_forensics.db

Requires: sudo / root privileges for packet capture.
Usage:   sudo ./venv/bin/python3 brain/traffic_agent.py
"""

import os
import sys
import time
import json
import requests
import threading
from collections import defaultdict
import ipaddress

# Resolve venv modules when running as root
sys.path.append("/home/mahanth-s/sdnproject/venv/lib/python3.12/site-packages")

from scapy.all import sniff, IP, IPv6, TCP, UDP, Ether, get_if_hwaddr

# ============================================================================
# CONFIGURATION
# ============================================================================

INTERFACE = "any"
MONITORED_SUBNETS = []
API_URL = "http://127.0.0.1:5000/api/v1/telemetry/flows"


def _load_sentinel_env_file() -> None:
    """Load restricted runtime env file into os.environ without overwriting caller env (DEC-P2-04)."""
    env_path = (os.environ.get("SENTINEL_ENV_FILE") or "/etc/sdn-sentinel/sentinel.env").strip()
    if not env_path or not os.path.isfile(env_path) or not os.access(env_path, os.R_OK):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip()
                if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                    val = val[1:-1]
                if key:
                    os.environ.setdefault(key, val)
    except Exception:
        pass


def _get_system_api_headers() -> dict:
    key = (os.environ.get("SENTINEL_SYSTEM_API_KEY") or "").strip()
    return {"X-API-Key": key} if key else {}

def load_agent_config():
    global INTERFACE, MONITORED_SUBNETS
    config_path = "/home/mahanth-s/sdnproject/config.json"
    try:
        if os.path.exists(config_path):
            with open(config_path, "r") as f:
                cfg = json.load(f)
                INTERFACE = cfg.get("sniffer_interface", "mirror0")
                subnets_raw = cfg.get("monitored_subnets", [])
                MONITORED_SUBNETS = [ipaddress.ip_network(s) for s in subnets_raw]
                print(f"[⚙️] Loaded config: Interface={INTERFACE}, Subnets={subnets_raw}")
    except Exception as e:
        print(f"[⚠️] Failed to load config: {e}")

load_agent_config()

# ============================================================================
# ROOT PRIVILEGE CHECK
# ============================================================================

def check_root():
    """Exit if not running as root — required for packet capture."""
    if os.geteuid() != 0:
        print("[✗] ERROR: This agent requires root privileges for packet capture.")
        print("    Run with: sudo ./venv/bin/python3 brain/traffic_agent.py")
        sys.exit(1)
    print("[✓] Running with root privileges.")

def is_monitored_ip(ip: str) -> bool:
    """Checks if an IP falls within the monitored subnets configuration."""
    if not ip or ":" in ip: 
        return False
    try:
        ip_obj = ipaddress.ip_address(ip)
        if not MONITORED_SUBNETS:
            # Fallback to general private ranges
            if ip.startswith("192.168."): return True
            if ip.startswith("10."): return True
            if ip.startswith("172."):
                second_octet = int(ip.split('.')[1])
                if 16 <= second_octet <= 31: return True
            return False
        return any(ip_obj in net for net in MONITORED_SUBNETS)
    except:
        return False

# ============================================================================
# FLOW AGGREGATOR
# ============================================================================

class FlowAggregator:
    """
    Tracks raw flow metadata. Generates a FlowID identical to the 
    Java Telemetry Service (SrcIP-DstIP:DstPort-Protocol) for correlation.
    """

    def __init__(self, flow_timeout: float = 60.0, max_flows: int = 2000, max_batch_size: int = 200):
        self.flows = {}
        self.lock = threading.Lock()
        self.packet_count = 0
        self.last_log_time = time.time()
        self.flow_timeout = flow_timeout
        self.max_flows = max_flows
        self.max_batch_size = max_batch_size
        self.evicted_flows = 0

    def prune_expired_flows(self, now: float = None):
        """Evict idle or excess flows so memory and API sync payloads remain bounded."""
        now = now or time.time()
        with self.lock:
            expired = [k for k, v in self.flows.items() if (now - v.get("last_time", now)) > self.flow_timeout]
            for k in expired:
                del self.flows[k]
                self.evicted_flows += 1

            if len(self.flows) > self.max_flows:
                excess = len(self.flows) - self.max_flows
                oldest = sorted(self.flows.items(), key=lambda item: item[1].get("last_time", 0))[:excess]
                for k, _ in oldest:
                    del self.flows[k]
                    self.evicted_flows += 1
        
    def process_packet(self, pkt):
        # Only process IPv4
        if IP not in pkt:
            return

        self.packet_count += 1

        # Log throughput periodically
        now = time.time()
        if now - self.last_log_time > 10.0:
            print(f"[📦] Packets captured: {self.packet_count}")
            self.last_log_time = now

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst

        raw_src_mac = pkt[Ether].src if Ether in pkt else None
        raw_dst_mac = pkt[Ether].dst if Ether in pkt else None

        src_monitored = is_monitored_ip(src_ip)
        dst_monitored = is_monitored_ip(dst_ip)
        if not src_monitored and not dst_monitored:
            return

        # Never attribute gateway/switch wire MACs to external IPs
        src_mac = raw_src_mac if src_monitored else None
        dst_mac = raw_dst_mac if dst_monitored else None

        proto = pkt[IP].proto
        src_port = 0
        dst_port = 0

        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        # Flow ID Generation (matches Java Telemetry FlowAssembler Option B)
        # format: srcIp-dstIp:dstPort-protocol
        forward_key = f"{src_ip}-{dst_ip}:{dst_port}-{proto}"
        backward_key = f"{dst_ip}-{src_ip}:{src_port}-{proto}"

        with self.lock:
            if backward_key in self.flows:
                flow_id = backward_key
            else:
                flow_id = forward_key

            pkt_len = len(pkt)
            
            if flow_id not in self.flows:
                self.flows[flow_id] = {
                    "flow_id": flow_id,
                    "start_time": now,
                    "last_time": now,
                    "src_ip": src_ip if flow_id == forward_key else dst_ip,
                    "dst_ip": dst_ip if flow_id == forward_key else src_ip,
                    "src_mac": src_mac if flow_id == forward_key else dst_mac,
                    "dst_mac": dst_mac if flow_id == forward_key else src_mac,
                    "src_port": src_port if flow_id == forward_key else dst_port,
                    "dst_port": dst_port if flow_id == forward_key else src_port,
                    "protocol": proto,
                    "packet_count": 1,
                    "total_bytes": pkt_len
                }
            else:
                f = self.flows[flow_id]
                f["last_time"] = now
                f["packet_count"] += 1
                f["total_bytes"] += pkt_len

        if len(self.flows) > self.max_flows:
            self.prune_expired_flows(now)

    def flush_to_api(self):
        """Periodically sync active flows to the API Server."""
        now = time.time()
        self.prune_expired_flows(now)
        with self.lock:
            if not self.flows:
                return
            flows_to_write = sorted(
                self.flows.values(),
                key=lambda f: f.get("last_time", 0),
                reverse=True,
            )[:self.max_batch_size]
        
        headers = _get_system_api_headers()
        if not headers:
            print("[⚠️] SENTINEL_SYSTEM_API_KEY not configured; refusing unauthenticated telemetry flow flush")
            return False

        try:
            payload = {"flows": flows_to_write}
            response = requests.post(API_URL, json=payload, headers=headers, timeout=2.0)
            response.raise_for_status()
            return True
        except requests.RequestException as e:
            print(f"[⚠️] API sync error: {e}")
            return False

# ============================================================================
# WORKER THREADS
# ============================================================================

def sniffer_worker(aggregator):
    """Capture packets on the network interface."""
    print(f"[📡] Starting sniffer on {INTERFACE}...")
    try:
        sniff(
            iface=None if INTERFACE == "any" else INTERFACE,
            prn=lambda p: aggregator.process_packet(p),
            store=0,
            filter="ip"
        )
    except Exception as e:
        print(f"[✗] Sniffer failed: {e}")
        print(f"    Check that the interface '{INTERFACE}' exists: ip link show")

def db_writer_worker(aggregator):
    """Periodically flush memory to API and write stats."""
    while True:
        try:
            aggregator.flush_to_api()
            
            # Write agent stats for runtime audit (orchestrator check)
            stats = {
                "packets_captured": aggregator.packet_count,
                "sniffer_interface": INTERFACE,
                "monitored_subnets": [str(s) for s in MONITORED_SUBNETS],
                "last_flow_timestamp": time.time()
            }
            with open("/tmp/sdn_agent_stats.json", "w") as sf:
                json.dump(stats, sf)
                
        except Exception as e:
            pass
        time.sleep(3.0)

# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    _load_sentinel_env_file()
    check_root()

    try:
        with open("/tmp/sdn_agent.pid", "w") as f:
            f.write(str(os.getpid()) + "\n")
    except Exception as e:
        print(f"[⚠️] Could not write PID file: {e}")

    print(f"[+] SDN Sentinel Traffic Agent V4 (Forensics Mode)")
    print(f"    Interface : {INTERFACE}")
    print(f"    API Server: {API_URL}")

    aggregator = FlowAggregator()

    t_sniffer = threading.Thread(target=sniffer_worker, args=(aggregator,), daemon=True)
    t_writer = threading.Thread(target=db_writer_worker, args=(aggregator,), daemon=True)
    
    t_sniffer.start()
    t_writer.start()

    print("[✓] All threads started. Monitoring live traffic...\n")
    try:
        while True:
            if not t_sniffer.is_alive() or not t_writer.is_alive():
                print("\n[CRITICAL] Background worker died. Failing fast to allow process manager restart.", file=sys.stderr)
                sys.exit(1)
            time.sleep(2)
    except KeyboardInterrupt:
        print("\n[*] Agent shutting down.")

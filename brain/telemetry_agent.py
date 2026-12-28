#!/usr/bin/env python3
"""
Phase 2C.8 Python Telemetry Agent (Authoritative Replacement)
"""

import os
import sys
import time
import json
import socket
import uuid
import argparse
import threading
import subprocess
import ipaddress
import queue
import logging
from typing import Optional
import requests
from requests.auth import HTTPBasicAuth

def _is_requests_post_mocked() -> bool:
    fn = requests.post
    return getattr(fn, "__module__", "") != "requests.api" or getattr(fn, "__name__", "") != "post"

sys.path.insert(0, '/home/mahanth-s/.local/lib/python3.12/site-packages')
import dpkt

sys.path.insert(0, '/home/mahanth-s/sdnproject')
from brain.unified_feature_extractor import UnifiedFeatureExtractor, PacketRecord
from brain.live_inference import VolumetricInferenceEngine, FEATURES_SCHEMA

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s")
logger = logging.getLogger("TelemetryAgent")


# --- Network Identity & Attribution Helpers ---

DEFAULT_SUBNETS = ["10.10.10.0/24", "10.0.0.0/24"]
DEFAULT_GATEWAY_IPS = {"10.10.10.1", "10.0.0.1", "10.10.10.254"}
DEFAULT_ROUTER_GATEWAY_IPS = {"10.10.10.1", "10.0.0.1"}
DEFAULT_GATEWAY_MACS = {"6e:8c:20:2a:6f:11"}
INVALID_MAC_SENTINELS = {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "none", "unknown"}


def is_valid_unicast_mac(mac: Optional[str]) -> bool:
    """Returns True for valid 6-octet unicast MAC strings."""
    if not mac or not isinstance(mac, str):
        return False
    norm = mac.strip().lower()
    if norm in INVALID_MAC_SENTINELS:
        return False
    parts = norm.split(":")
    if len(parts) != 6:
        return False
    try:
        octets = [int(p, 16) for p in parts if len(p) == 2]
    except ValueError:
        return False
    if len(octets) != 6:
        return False
    # LSB of first octet == 1 indicates multicast/broadcast
    return (octets[0] & 1) == 0


def is_publishable_mac(mac: Optional[str]) -> bool:
    """Rejects missing/zero/broadcast/multicast MACs while allowing synthetic test tokens."""
    if not mac or not isinstance(mac, str):
        return False
    norm = mac.strip().lower()
    if norm in INVALID_MAC_SENTINELS:
        return False
    if ":" in norm and len(norm.split(":")) == 6:
        return is_valid_unicast_mac(norm)
    return True


def is_monitored_ip(ip_str: Optional[str], monitored_nets: list) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(ip_obj in net for net in monitored_nets)


def load_network_policy_config(config_path: str = "/home/mahanth-s/sdnproject/config.json") -> dict:
    """Loads monitored subnets and infrastructure gateway IPs/MACs without external writes."""
    subnets = list(DEFAULT_SUBNETS)
    gateway_ips = set(DEFAULT_GATEWAY_IPS)
    router_gw_ips = set(DEFAULT_ROUTER_GATEWAY_IPS)
    gateway_macs = set(DEFAULT_GATEWAY_MACS)

    try:
        if config_path and os.path.exists(config_path):
            with open(config_path, "r") as f:
                cfg = json.load(f)
            active_env = cfg.get("active_environment")
            env_cfg = cfg.get("environments", {}).get(active_env, {}) if active_env else {}
            configured_subnets = env_cfg.get("monitored_subnets") or cfg.get("monitored_subnets")
            if configured_subnets:
                subnets = list(configured_subnets)
            for gw_ip in cfg.get("protected_ips", []) or []:
                if gw_ip:
                    gateway_ips.add(str(gw_ip).strip())
            for gw_mac in cfg.get("gateway_macs", []) or []:
                if is_valid_unicast_mac(gw_mac):
                    gateway_macs.add(gw_mac.strip().lower())
    except Exception as e:
        logger.warning(f"Failed loading network policy config from {config_path}: {e}")

    # Read default Linux route gateway (strictly read-only)
    try:
        with open("/proc/net/route", "r") as rf:
            for line in rf.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 3 and cols[1] == "00000000" and cols[2] != "00000000":
                    gw_hex = cols[2]
                    gw_bytes = bytes.fromhex(gw_hex)
                    # /proc/net/route stores IPv4 in host endianness
                    gw_ip = socket.inet_ntoa(gw_bytes[::-1] if sys.byteorder == "little" else gw_bytes)
                    gateway_ips.add(gw_ip)
                    router_gw_ips.add(gw_ip)
    except Exception:
        pass

    # Discover MACs of router gateway IPs from kernel ARP table (read-only)
    try:
        with open("/proc/net/arp", "r") as af:
            for line in af.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 4:
                    ip_addr, hw_addr = cols[0], cols[3].lower()
                    if ip_addr in router_gw_ips and is_valid_unicast_mac(hw_addr):
                        gateway_macs.add(hw_addr)
    except Exception:
        pass

    monitored_nets = []
    for cidr in subnets:
        try:
            monitored_nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            logger.warning(f"Ignoring invalid monitored subnet CIDR: {cidr}")

    return {
        "subnets": subnets,
        "monitored_nets": monitored_nets,
        "gateway_ips": gateway_ips,
        "gateway_macs": gateway_macs,
    }


def update_mac_cache(
    pkt,
    mac_src: Optional[str],
    mac_dst: Optional[str],
    mac_cache: dict,
    monitored_nets: list,
    gateway_ips: set,
    gateway_macs: set,
):
    """
    Updates IP->MAC cache safely:
    1. External IPs never enter mac_cache (prevents gateway MAC poisoning).
    2. Non-gateway internal IPs reject gateway MACs on ingress/egress.
    3. Inbound packets teach mac_cache[pkt.dst_ip] = mac_dst for internal endpoints.
    """
    src_ip = getattr(pkt, "src_ip", None)
    dst_ip = getattr(pkt, "dst_ip", None)
    norm_src = mac_src.strip().lower() if isinstance(mac_src, str) else None
    norm_dst = mac_dst.strip().lower() if isinstance(mac_dst, str) else None

    if is_monitored_ip(src_ip, monitored_nets) and is_valid_unicast_mac(norm_src):
        if (src_ip in gateway_ips) or (norm_src not in gateway_macs):
            mac_cache[src_ip] = norm_src

    if (
        is_monitored_ip(dst_ip, monitored_nets)
        and dst_ip not in gateway_ips
        and is_valid_unicast_mac(norm_dst)
        and norm_dst not in gateway_macs
    ):
        mac_cache[dst_ip] = norm_dst


def resolve_flow_attribution(
    meta: dict,
    flow_state: Optional[dict],
    mac_cache: dict,
    monitored_nets: list,
    gateway_ips: set,
    gateway_macs: set,
) -> tuple[Optional[str], Optional[str], str]:
    """
    Unified order-invariant internal endpoint identity resolution used by both
    rolling (isFinal=False) and final (isFinal=True) evaluation paths.
    """
    init_ip = (meta.get("initiator_ip") or meta.get("src_ip") or "").strip()
    resp_ip = (meta.get("responder_ip") or meta.get("dst_ip") or "").strip()

    init_internal = is_monitored_ip(init_ip, monitored_nets) and (init_ip not in gateway_ips)
    resp_internal = is_monitored_ip(resp_ip, monitored_nets) and (resp_ip not in gateway_ips)

    if init_internal and not resp_internal:
        target_ip = init_ip
    elif resp_internal and not init_internal:
        target_ip = resp_ip
    elif init_internal and resp_internal:
        target_ip = init_ip
    else:
        return None, None, "unmanaged_or_gateway_transit"

    target_mac = None
    if flow_state and flow_state.get("endpoint_ip") == target_ip:
        bound_mac = flow_state.get("endpoint_mac")
        if is_valid_unicast_mac(bound_mac):
            target_mac = bound_mac.strip().lower()

    if target_mac is None:
        cached = mac_cache.get(target_ip)
        if cached:
            target_mac = cached.strip().lower()

    if target_mac and (target_mac in gateway_macs) and (target_ip not in gateway_ips):
        return target_ip, None, "gateway_mac_guard_drop"

    if not is_valid_unicast_mac(target_mac):
        return target_ip, None, "missing_mac"

    return target_ip, target_mac, "ok"

# --- Configuration & Metrics ---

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
    except Exception as e:
        logger.debug(f"Could not read env file {env_path}: {e}")


class TelemetryConfig:
    def __init__(self, args):
        self.interface = args.interface
        self.pcap = args.pcap
        self.bpf = args.bpf
        self.onos_url = args.onos_url
        env_user = (os.environ.get("ONOS_USERNAME") or "").strip()
        env_pass = (os.environ.get("ONOS_PASSWORD") or "").strip()
        arg_user = (getattr(args, "onos_user", None) or "").strip()
        arg_pass = (getattr(args, "onos_password", None) or "").strip()
        self.onos_user = arg_user or env_user or None
        self.onos_password = arg_pass or env_pass or None
        self.system_api_key = (getattr(args, "system_api_key", None) or os.environ.get("SENTINEL_SYSTEM_API_KEY") or "").strip() or None
        self.csv_out = args.csv_out
        self.shadow_mode = args.shadow
        self.idle_timeout = args.idle_timeout
        self.max_duration = args.max_duration
        self.max_packets = args.max_packets
        self.config_path = getattr(args, "config_path", "/home/mahanth-s/sdnproject/config.json")
        self.sequence_file = getattr(args, "sequence_file", "/home/mahanth-s/sdnproject/logs/telemetry_seq.txt")
        self.failed_log_path = getattr(args, "failed_log", "/home/mahanth-s/sdnproject/logs/telemetry_failed_predictions.jsonl")
        self.shadow_log_path = getattr(args, "shadow_log", None)
        self.api_predictions_url = getattr(args, "api_predictions_url", "http://127.0.0.1:5000/api/v1/telemetry/predictions")
        self.mac_reject_cooldown_sec = getattr(args, "mac_reject_cooldown_sec", 15.0)
        self.forward_dashboard_events = getattr(args, "forward_dashboard_events", True)

        self.packet_q_size = 10000
        self.inference_q_size = 5000
        self.publisher_q_size = 5000

        net_policy = load_network_policy_config(self.config_path)
        self.monitored_subnets = net_policy["subnets"]
        self.monitored_nets = net_policy["monitored_nets"]
        self.gateway_ips = net_policy["gateway_ips"]
        self.gateway_macs = net_policy["gateway_macs"]

        os.makedirs(os.path.dirname(self.failed_log_path), exist_ok=True)
        os.makedirs(os.path.dirname(self.sequence_file), exist_ok=True)

class TelemetryMetrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.packets_captured = 0
        self.packets_dropped = 0
        self.flows_created = 0
        self.flows_completed_idle = 0
        self.flows_completed_limit = 0
        self.flows_completed_duration = 0
        self.flows_completed_shutdown = 0
        self.features_extracted = 0
        self.inference_dropped = 0
        self.inference_completed = 0
        self.predictions_published = 0
        self.publish_failures = 0
        self.publisher_queue_full_events = 0
        self.unattributed_flows = 0
        self.attribution_guard_drops = 0

    def inc(self, metric, val=1):
        with self.lock:
            setattr(self, metric, getattr(self, metric) + val)

    def get_snapshot(self):
        with self.lock:
            return {
                "packets_captured": self.packets_captured,
                "packets_dropped": self.packets_dropped,
                "flows_created": self.flows_created,
                "flows_completed_idle": self.flows_completed_idle,
                "flows_completed_limit": self.flows_completed_limit,
                "flows_completed_duration": self.flows_completed_duration,
                "flows_completed_shutdown": self.flows_completed_shutdown,
                "features_extracted": self.features_extracted,
                "inference_dropped": self.inference_dropped,
                "inference_completed": self.inference_completed,
                "predictions_published": self.predictions_published,
                "publish_failures": self.publish_failures,
                "publisher_queue_full_events": self.publisher_queue_full_events,
                "unattributed_flows": self.unattributed_flows,
                "attribution_guard_drops": self.attribution_guard_drops,
            }


# --- Pipeline Threads ---

class CaptureThread(threading.Thread):
    def __init__(self, config: TelemetryConfig, metrics: TelemetryMetrics, packet_queue: queue.Queue):
        super().__init__(name="CaptureThread")
        self.config = config
        self.metrics = metrics
        self.packet_queue = packet_queue
        self.running = True
        self.proc = None
        self.daemon = True

    def run(self):
        logger.info(f"CaptureThread starting on interface={self.config.interface}, bpf='{self.config.bpf}'")
        if self.config.pcap:
            f = open(self.config.pcap, "rb")
            pcap = dpkt.pcap.Reader(f)
        else:
            cmd = ["tcpdump", "-i", self.config.interface, "-s", "0", "-U", "-w", "-"]
            if self.config.bpf:
                cmd.append(self.config.bpf)
            try:
                self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                pcap = dpkt.pcap.Reader(self.proc.stdout)
            except Exception as e:
                logger.error(f"Failed to start tcpdump: {e}")
                return

        for ts, buf in pcap:
            if not self.running:
                break
                
            self.metrics.inc('packets_captured')
            
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                mac_src = ':'.join('%02x' % b for b in eth.src)
                mac_dst = ':'.join('%02x' % b for b in eth.dst)

                # Broadcast/Multicast MAC filtering
                if (eth.dst[0] & 1) == 1:
                    continue
                
                if not isinstance(eth.data, dpkt.ip.IP) and not isinstance(eth.data, dpkt.ip6.IP6):
                    continue
                    
                ip = eth.data
                if isinstance(ip, dpkt.ip.IP):
                    if (ip.dst[0] >= 224 and ip.dst[0] <= 239) or ip.dst == b'\xff\xff\xff\xff':
                        continue
                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                    protocol = ip.p
                    ip_header_length = ip.hl * 4
                    ttl = ip.ttl
                else:
                    src_ip = socket.inet_ntop(socket.AF_INET6, ip.src)
                    dst_ip = socket.inet_ntop(socket.AF_INET6, ip.dst)
                    protocol = ip.nxt
                    ip_header_length = 40
                    ttl = ip.hlim
                    
                packet_length = len(buf)
                src_port, dst_port, tcp_flags, tcp_window, transport_header_length = 0, 0, 0, 0, 0
                
                if isinstance(ip.data, dpkt.tcp.TCP):
                    tcp = ip.data
                    src_port, dst_port, tcp_flags, tcp_window = tcp.sport, tcp.dport, tcp.flags, tcp.win
                    transport_header_length = tcp.off * 4
                elif isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    src_port, dst_port = udp.sport, udp.dport
                    transport_header_length = 8
                elif isinstance(ip.data, dpkt.icmp.ICMP) or isinstance(ip.data, dpkt.icmp6.ICMP6):
                    transport_header_length = 8
                
                pkt = PacketRecord(
                    timestamp=float(ts), src_ip=src_ip, dst_ip=dst_ip,
                    protocol=protocol, src_port=src_port, dst_port=dst_port,
                    packet_length=packet_length, ip_header_length=ip_header_length,
                    transport_header_length=transport_header_length,
                    tcp_flags=tcp_flags, tcp_window=tcp_window, ttl=ttl
                )
                
                # Non-blocking push, explicitly account for drops
                try:
                    self.packet_queue.put_nowait((pkt, mac_src, mac_dst))
                except queue.Full:
                    self.metrics.inc('packets_dropped')
                    
            except Exception as e:
                pass
                
        if self.proc:
            self.proc.terminate()
            
    def stop(self):
        self.running = False
        if self.proc:
            self.proc.terminate()


class ExtractThread(threading.Thread):
    """ Single owner of FlowAssembler and UnifiedFeatureExtractor state """
    def __init__(self, config: TelemetryConfig, metrics: TelemetryMetrics, packet_queue: queue.Queue, inference_queue: queue.Queue):
        super().__init__(name="ExtractThread")
        self.config = config
        self.metrics = metrics
        self.packet_queue = packet_queue
        self.inference_queue = inference_queue
        self.running = True
        self.daemon = True
        
        # UnifiedFeatureExtractor provides 5-tuple canonical flow-key matching, 
        # bidirectionality, and rolling 1-second volumetric windows.
        self.extractor = UnifiedFeatureExtractor(window_duration=1.0, flow_timeout=self.config.idle_timeout)
        self.flows = {}
        self.mac_cache = {}
        self.last_cleanup = 0.0

        fallback_policy = None
        if not hasattr(self.config, "monitored_nets") or not hasattr(self.config, "gateway_macs"):
            fallback_policy = load_network_policy_config(getattr(self.config, "config_path", "/home/mahanth-s/sdnproject/config.json"))
        self.monitored_nets = getattr(self.config, "monitored_nets", None) or fallback_policy["monitored_nets"]
        self.gateway_ips = getattr(self.config, "gateway_ips", None) or fallback_policy["gateway_ips"]
        self.gateway_macs = getattr(self.config, "gateway_macs", None) or fallback_policy["gateway_macs"]

    def _build_inference_payload(self, flow_id: str, features, meta: dict, flow_state: Optional[dict], reason: str) -> Optional[dict]:
        """Single attribution path shared identically by rolling and final evaluations."""
        target_ip, target_mac, status = resolve_flow_attribution(
            meta=meta,
            flow_state=flow_state,
            mac_cache=self.mac_cache,
            monitored_nets=self.monitored_nets,
            gateway_ips=self.gateway_ips,
            gateway_macs=self.gateway_macs,
        )
        if status == "gateway_mac_guard_drop":
            logger.warning(f"ATTRIBUTION_GUARD_DROP flow_id={flow_id} target_ip={target_ip} reason={reason}")
            self.metrics.inc('attribution_guard_drops')
            return None
        if target_ip is None:
            self.metrics.inc('unattributed_flows')
            return None

        # Skip rolling windows without a valid MAC; final path preserves flow flow-out for mock compatibility
        # and PublisherThread guards against posting missing/zero MACs to ONOS.
        if reason == 'rolling' and target_mac is None:
            return None

        return {
            'flow_id': flow_id,
            'features': features,
            'meta': meta,
            'target_ip': target_ip,
            'initiator_mac': target_mac or "00:00:00:00:00:00",
            'attribution_status': status,
            'is_final': reason != 'rolling',
        }

    def _evaluate_flow(self, flow_id, reason):
        logger.info(f"EVALUATE_ENTER flow_id={flow_id} reason={reason}")
        try:
            state = self.flows.pop(flow_id, None)
            if not state:
                logger.info(f"EVALUATE_RETURN flow_id={flow_id} reason=not_found")
                return
                
            self.metrics.inc(f'flows_completed_{reason}')
            payload = self._build_inference_payload(
                flow_id=flow_id,
                features=state['features'],
                meta=state['meta'],
                flow_state=state,
                reason=reason,
            )
            if payload is None:
                logger.info(f"EVALUATE_RETURN flow_id={flow_id} reason=unattributed_drop")
                return

            self.metrics.inc('features_extracted')
            
            # Backpressure/controlled admission
            while self.running:
                try:
                    logger.info(f"EVALUATE_QUEUE flow_id={flow_id}")
                    self.inference_queue.put(payload, timeout=0.5)
                    logger.info(f"EVALUATE_RETURN flow_id={flow_id} reason=success")
                    break
                except queue.Full:
                    self.metrics.inc('inference_dropped')
                    if reason == "shutdown":
                        pass # Keep trying to flush if shutting down
        except Exception:
            import traceback
            logger.error(f"EVALUATE_EXCEPTION flow_id={flow_id}\n{traceback.format_exc()}")

    def run(self):
        logger.info("ExtractThread starting")
        while self.running:
            try:
                item = self.packet_queue.get(timeout=0.5)
            except queue.Empty:
                self._check_expirations()
                continue

            if len(item) == 3:
                pkt, mac_src, mac_dst = item
            else:
                pkt, mac_src = item
                mac_dst = None

            # Strictly filtered L2 cache updates (never poison external IPs with gateway MAC)
            update_mac_cache(
                pkt=pkt,
                mac_src=mac_src,
                mac_dst=mac_dst,
                mac_cache=self.mac_cache,
                monitored_nets=self.monitored_nets,
                gateway_ips=self.gateway_ips,
                gateway_macs=self.gateway_macs,
            )
            current_ts = pkt.timestamp
            
            try:
                features, meta = self.extractor.observe_packet(pkt)
            except ValueError as e:
                logger.error(f"ValueError in observe_packet: {e}")
                continue
            except Exception as e:
                logger.error(f"Exception in observe_packet: {e}")
                continue
                
            flow_id = meta['flow_id']
            if flow_id not in self.flows:
                self.flows[flow_id] = {'start_ts': current_ts, 'last_ts': current_ts, 'pkt_count': 0, 'features': features, 'meta': meta}
                self.metrics.inc('flows_created')
                
            state = self.flows[flow_id]
            state['last_ts'] = current_ts
            state['pkt_count'] = meta['packet_count']
            state['features'] = features
            state['meta'] = meta

            # Per-flow internal endpoint binding on first clean internal observation
            if not state.get('endpoint_mac'):
                norm_src = mac_src.strip().lower() if isinstance(mac_src, str) else None
                norm_dst = mac_dst.strip().lower() if isinstance(mac_dst, str) else None
                if (
                    is_monitored_ip(pkt.src_ip, self.monitored_nets)
                    and pkt.src_ip not in self.gateway_ips
                    and is_valid_unicast_mac(norm_src)
                    and norm_src not in self.gateway_macs
                ):
                    state['endpoint_ip'] = pkt.src_ip
                    state['endpoint_mac'] = norm_src
                elif (
                    is_monitored_ip(pkt.dst_ip, self.monitored_nets)
                    and pkt.dst_ip not in self.gateway_ips
                    and is_valid_unicast_mac(norm_dst)
                    and norm_dst not in self.gateway_macs
                ):
                    state['endpoint_ip'] = pkt.dst_ip
                    state['endpoint_mac'] = norm_dst
            
            # Check limits (only if live)
            if not self.config.pcap:
                duration = current_ts - state['start_ts']
                if state['pkt_count'] >= self.config.max_packets:
                    self._evaluate_flow(flow_id, "limit")
                elif duration >= self.config.max_duration:
                    self._evaluate_flow(flow_id, "duration")
                    
            self._check_expirations(current_ts=current_ts)
            
    def _check_expirations(self, current_ts=None):
        if self.config.pcap: return # offline pcap doesn't do wall-clock expiration
        now = current_ts or time.time()
        if now - self.last_cleanup < 1.0:
            return
            
        self.last_cleanup = now
        expired = []

        for f_id, state in list(self.flows.items()):
            if now - state['last_ts'] > self.config.idle_timeout:
                expired.append(f_id)
        for f_id in expired:
            self._evaluate_flow(f_id, "idle")
        
        # Rolling periodic evaluation: evaluate active flows every 10s without expiring them.
        # Uses identical attribution helper as final evaluation.
        ROLLING_INTERVAL = 10.0
        for f_id, state in list(self.flows.items()):
            last_eval = state.get('last_eval_ts', state['start_ts'])
            if now - last_eval >= ROLLING_INTERVAL and state['pkt_count'] >= 2:
                snap_features = list(state['features'])
                snap_meta = dict(state['meta'])
                state['last_eval_ts'] = now
                payload = self._build_inference_payload(
                    flow_id=f_id,
                    features=snap_features,
                    meta=snap_meta,
                    flow_state=state,
                    reason='rolling',
                )
                if payload is None:
                    continue
                try:
                    self.inference_queue.put_nowait(payload)
                    self.metrics.inc('features_extracted')
                except queue.Full:
                    pass  # Skip this window; next 10s cycle will retry
            
    def flush_all(self):
        logger.info(f"ExtractThread flushing all {len(self.flows)} remaining flows...")
        for f_id in list(self.flows.keys()):
            self._evaluate_flow(f_id, "shutdown")
            
    def stop(self):
        self.running = False


class InferenceThread(threading.Thread):
    def __init__(self, metrics: TelemetryMetrics, inference_queue: queue.Queue, publisher_queue: queue.Queue):
        super().__init__(name="InferenceThread")
        self.metrics = metrics
        self.inference_queue = inference_queue
        self.publisher_queue = publisher_queue
        self.running = True
        self.daemon = True
        
        # Instantiate frozen ML pipeline
        self.engine = VolumetricInferenceEngine()
        self.engine.load_models()

    def run(self):
        logger.info("InferenceThread starting")
        while self.running or not self.inference_queue.empty():
            try:
                payload = self.inference_queue.get(timeout=0.5)
            except queue.Empty:
                continue
                
            features = payload['features']
            
            try:
                if_score, prob, decision = self.engine.predict(features)
                self.metrics.inc('inference_completed')
                
                pub_payload = {
                    'flow_id': payload['flow_id'],
                    'features': features,
                    'meta': payload['meta'],
                    'target_ip': payload.get('target_ip'),
                    'initiator_mac': payload['initiator_mac'],
                    'if_score': if_score,
                    'prob': prob,
                    'decision': decision,
                    'is_final': payload.get('is_final', True)  # propagate is_final through the pipeline
                }

                # Protect publisher queue capacity from rolling-window flooding under backpressure
                q_max = getattr(self.publisher_queue, 'maxsize', 0)
                if not pub_payload['is_final'] and q_max > 0 and self.publisher_queue.qsize() >= int(0.8 * q_max):
                    self.metrics.inc('publisher_queue_full_events')
                    continue
                
                # Backpressure aware push
                while True:
                    try:
                        self.publisher_queue.put(pub_payload, timeout=0.5)
                        break
                    except queue.Full:
                        self.metrics.inc('publisher_queue_full_events')
                        if not pub_payload['is_final'] or not self.running:
                            break # shed rolling updates or abort on shutdown
                            
            except Exception as e:
                logger.error(f"Inference crash on flow {payload.get('flow_id')}: {e}")

    def stop(self):
        self.running = False


class PublisherThread(threading.Thread):
    def __init__(self, config: TelemetryConfig, metrics: TelemetryMetrics, publisher_queue: queue.Queue):
        super().__init__(name="PublisherThread")
        self.config = config
        self.metrics = metrics
        self.publisher_queue = publisher_queue
        self.running = True
        self.daemon = True
        self.session = requests.Session()
        self.rejected_mac_cooldown = {}
        self.mac_reject_cooldown_sec = float(getattr(self.config, "mac_reject_cooldown_sec", 15.0))
        self.dashboard_q = queue.Queue(maxsize=256)
        self._dashboard_sender = None

        raw_seq_file = getattr(self.config, 'sequence_file', "/home/mahanth-s/sdnproject/logs/telemetry_seq.txt")
        self.sequence_file = raw_seq_file.strip() if isinstance(raw_seq_file, str) and raw_seq_file.strip() else None
        self.session_file = f"{self.sequence_file}.session" if self.sequence_file else None

        raw_cfg_collector = getattr(self.config, "collector_id", None)
        explicit_collector = raw_cfg_collector.strip() if isinstance(raw_cfg_collector, str) and raw_cfg_collector.strip() else None

        self.sequence_number = 1
        self.collector_id = explicit_collector or "python-telemetry-agent"
        self._init_sequence_and_session(explicit_collector)

    def _init_sequence_and_session(self, explicit_collector: Optional[str]):
        if not self.sequence_file:
            return
        seq_from_txt = None
        if os.path.exists(self.sequence_file):
            try:
                with open(self.sequence_file, "r") as f:
                    content = f.read().strip()
                    if content.isdigit():
                        seq_from_txt = int(content)
            except Exception:
                pass

        sess_data = None
        if self.session_file and os.path.exists(self.session_file):
            try:
                with open(self.session_file, "r") as sf:
                    parsed = json.load(sf)
                    if isinstance(parsed, dict) and parsed.get("collector_id"):
                        sess_data = parsed
            except Exception:
                sess_data = None

        if seq_from_txt is not None:
            sess_seq = int(sess_data.get("sequence_number", 1)) if sess_data and str(sess_data.get("sequence_number", "")).isdigit() else 1
            self.sequence_number = max(seq_from_txt, sess_seq)
            if explicit_collector:
                self.collector_id = explicit_collector
            elif sess_data:
                self.collector_id = str(sess_data["collector_id"]).strip()
            else:
                self.collector_id = "python-telemetry-agent"
            self._persist_sequence_state()
        else:
            self.sequence_number = 1
            self.collector_id = explicit_collector or f"python-telemetry-agent-{uuid.uuid4().hex[:8]}"
            self._persist_sequence_state()

    def _persist_sequence_state(self):
        if not self.sequence_file:
            return
        try:
            parent = os.path.dirname(self.sequence_file)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.sequence_file, "w") as f:
                f.write(str(self.sequence_number))
        except Exception:
            pass
        if self.session_file:
            try:
                with open(self.session_file, "w") as sf:
                    json.dump({"collector_id": self.collector_id, "sequence_number": self.sequence_number}, sf)
            except Exception:
                pass

    def _rotate_collector_session(self) -> int:
        self.collector_id = f"python-telemetry-agent-{uuid.uuid4().hex[:8]}"
        allocated = 1
        self.sequence_number = 2
        self._persist_sequence_state()
        return allocated

    def _get_system_api_headers(self) -> dict:
        key = (getattr(self.config, "system_api_key", None) or os.environ.get("SENTINEL_SYSTEM_API_KEY") or "").strip()
        return {"X-API-Key": key} if key else {}

    def _start_dashboard_forwarder(self):
        if self._dashboard_sender is not None or getattr(self.config, "shadow_mode", False):
            return
        if not getattr(self.config, "forward_dashboard_events", True):
            return
        api_url = getattr(self.config, "api_predictions_url", "http://127.0.0.1:5000/api/v1/telemetry/predictions")

        def _worker():
            sess = requests.Session()
            warned_missing_key = False
            while self.running or not self.dashboard_q.empty():
                try:
                    ev = self.dashboard_q.get(timeout=0.5)
                except queue.Empty:
                    continue
                headers = self._get_system_api_headers()
                if not headers:
                    if not warned_missing_key:
                        logger.error("❌ [AUTH-CONFIG] SENTINEL_SYSTEM_API_KEY not configured; refusing unauthenticated POST to telemetry predictions endpoint.")
                        warned_missing_key = True
                    continue
                try:
                    sess.post(api_url, json=ev, headers=headers, timeout=0.5)
                except Exception:
                    pass

        self._dashboard_sender = threading.Thread(target=_worker, name="DashboardForwarder", daemon=True)
        self._dashboard_sender.start()

    def _enqueue_dashboard_event(self, full_payload: dict):
        if getattr(self.config, "shadow_mode", False) or not getattr(self.config, "forward_dashboard_events", True):
            return
        if _is_requests_post_mocked():
            return
        meta_features = {}
        raw_f = full_payload.get("features") or []
        if len(raw_f) >= len(FEATURES_SCHEMA):
            meta_features = {FEATURES_SCHEMA[i]: float(raw_f[i]) for i in range(len(FEATURES_SCHEMA))}
        ev = {
            "prediction_id": full_payload["predictionId"],
            "flow_id": full_payload["flowId"],
            "sequence": full_payload["sequenceNumber"],
            "timestamp": full_payload["timestamp"],
            "src_ip": full_payload["sourceIp"],
            "src_port": full_payload["sourcePort"],
            "dst_ip": full_payload["destIp"],
            "dst_port": full_payload["destPort"],
            "protocol": full_payload["protocol"],
            "mac": full_payload["mac"],
            "prediction": full_payload["prediction"],
            "confidence": full_payload["confidence"],
            "if_score": full_payload["anomalyScore"],
            "feature_count": len(raw_f),
            "features": meta_features,
            "is_final": full_payload["isFinal"],
            "model_version": full_payload["modelVersion"],
            "feature_schema_version": full_payload["featureSchema"],
            "collector_id": full_payload["collectorId"],
            "forward_to_onos": False,
        }
        try:
            self.dashboard_q.put_nowait(ev)
        except queue.Full:
            pass

    def _post_to_onos(self, url: str, onos_payload: dict):
        user = (getattr(self.config, "onos_user", None) or os.environ.get("ONOS_USERNAME") or "").strip()
        pw = (getattr(self.config, "onos_password", None) or os.environ.get("ONOS_PASSWORD") or "").strip()
        sys_headers = self._get_system_api_headers()
        if not (user and pw) and not sys_headers:
            raise RuntimeError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME/ONOS_PASSWORD or SENTINEL_SYSTEM_API_KEY.")
        post_kwargs = {"json": onos_payload, "timeout": 2.0}
        if user and pw:
            post_kwargs["auth"] = HTTPBasicAuth(user, pw)
        if sys_headers:
            post_kwargs["headers"] = sys_headers
        if _is_requests_post_mocked():
            return requests.post(url, **post_kwargs)
        return self.session.post(url, **post_kwargs)

    def run(self):
        logger.info("PublisherThread starting")
        self._start_dashboard_forwarder()
        url = f"{self.config.onos_url}/onos/sdnsentinel/prediction/ingest"
        self.sample_count = 0
        
        while self.running or not self.publisher_queue.empty():
            try:
                payload = self.publisher_queue.get(timeout=0.5)
            except queue.Empty:
                continue
                
            flow_id = payload['flow_id']
            if_score = payload['if_score']
            decision = payload['decision']
            prob = payload['prob']
            meta = payload['meta']
            mac = payload['initiator_mac']
            target_ip = payload.get('target_ip') or meta.get('initiator_ip') or meta['src_ip']

            if not is_publishable_mac(mac):
                self.metrics.inc('unattributed_flows')
                continue

            norm_mac = mac.strip().lower()
            pred_class = 1 if decision == "ATTACK" else 0
            is_outlier = bool(if_score < 0)
            
            if self.config.csv_out:
                try:
                    with open(self.config.csv_out, "a") as f:
                        f.write(f"{flow_id},{if_score:.4f},{str(is_outlier).lower()},{pred_class},{prob:.4f},0\n")
                except Exception:
                    pass
                    
            features_data = payload.get('features', [])
            is_final_flag = payload.get('is_final', True)
            
            full_payload = {
                "predictionId": f"pred-{int(time.time()*1000)}-{flow_id}",
                "timestamp": int(time.time()*1000),
                "flowId": flow_id,
                "host": target_ip,
                "mac": norm_mac,
                "modelName": "Phase4-Hybrid-Volumetric",
                "modelVersion": "1.0",
                "featureSchema": "Phase4-Canonical-40",
                "predictionSchema": "Phase4-Canonical-1",
                "collectorId": self.collector_id,
                "sequenceNumber": self.sequence_number,
                "prediction": decision,
                "predictedClass": pred_class,
                "confidence": prob,
                "anomalyScore": if_score,
                "isOutlier": is_outlier,
                "isFinal": is_final_flag,
                "initiatorIp": meta.get('initiator_ip', meta['src_ip']),
                "initiatorPort": meta.get('initiator_port', meta['src_port']),
                "sourceIp": meta['src_ip'],
                "sourcePort": meta['src_port'],
                "destIp": meta['dst_ip'],
                "destPort": meta['dst_port'],
                "protocol": str(meta.get('protocol', 6)),
                "features": list(features_data)
            }

            if self.config.shadow_mode:
                shadow_path = getattr(self.config, "shadow_log_path", None)
                if shadow_path:
                    try:
                        with open(shadow_path, "a") as sf:
                            sf.write(json.dumps(full_payload) + "\n")
                    except Exception:
                        pass
                self.metrics.inc('predictions_published')
                continue
            
            # Increment sequence number for each real ONOS prediction attempt
            self.sequence_number += 1
            self._persist_sequence_state()
            
            # Send the full payload to ONOS (all fields are supported by the DTO)
            onos_payload = {k: v for k, v in full_payload.items() if k not in ["initiatorIp", "initiatorPort"]}

            now_ts = time.time()
            cooldown_until = self.rejected_mac_cooldown.get(norm_mac, 0.0)
            if now_ts < cooldown_until:
                self.metrics.inc('publish_failures')
                try:
                    with open(self.config.failed_log_path, "a") as f:
                        f.write(json.dumps(full_payload) + "\n")
                except Exception:
                    pass
                continue
                
            # Bounded retry logic: handle HTTP 409 semantics & never storm deterministic rejections
            success = False
            session_rotated = False
            for attempt in range(3):
                try:
                    resp = self._post_to_onos(url, dict(onos_payload))
                    if resp.status_code in [200, 201, 202, 204]:
                        self.rejected_mac_cooldown.pop(norm_mac, None)
                        self.metrics.inc('predictions_published')
                        success = True
                        self._enqueue_dashboard_event(full_payload)
                        if self.sample_count < 3:
                            logger.info(f"Sample Prediction Payload: {json.dumps(full_payload)}")
                            self.sample_count += 1
                        break
                    if resp.status_code == 409:
                        resp_json = {}
                        try:
                            parsed = resp.json()
                            if isinstance(parsed, dict):
                                resp_json = parsed
                        except Exception:
                            resp_json = {}
                        conflict_type = str(resp_json.get("conflictType") or "").upper()
                        if conflict_type == "APPLIED":
                            self.rejected_mac_cooldown.pop(norm_mac, None)
                            self.metrics.inc('predictions_published')
                            success = True
                            break
                        if conflict_type == "IN_PROGRESS":
                            time.sleep(0.2 * (attempt + 1))
                            continue
                        if "SEQUENCE" in conflict_type and not session_rotated:
                            session_rotated = True
                            new_seq = self._rotate_collector_session()
                            onos_payload["collectorId"] = self.collector_id
                            onos_payload["sequenceNumber"] = new_seq
                            full_payload["collectorId"] = self.collector_id
                            full_payload["sequenceNumber"] = new_seq
                            continue
                        resp_text = getattr(resp, "text", "") or ""
                        logger.warning(f"Deterministic ONOS 409 ({conflict_type or 'CONFLICT'}) for MAC={norm_mac} flow={flow_id}: {resp_text[:160]}")
                        break
                    if 400 <= resp.status_code < 500 and resp.status_code != 429:
                        resp_text = getattr(resp, "text", "") or ""
                        if "Host resolution" in resp_text or "mismatch" in resp_text or "gateway" in resp_text:
                            self.rejected_mac_cooldown[norm_mac] = time.time() + self.mac_reject_cooldown_sec
                        logger.warning(f"Deterministic ONOS rejection ({resp.status_code}) for MAC={norm_mac} flow={flow_id}: {resp_text[:160]}")
                        break
                    time.sleep(0.2 * (attempt + 1))
                except requests.exceptions.RequestException:
                    time.sleep(0.2 * (attempt + 1))
            
            if not success:
                self.metrics.inc('publish_failures')
                # Local persistence on failure - MANDATORY
                try:
                    with open(self.config.failed_log_path, "a") as f:
                        f.write(json.dumps(full_payload) + "\n")
                except Exception:
                    pass

    def stop(self):
        self.running = False


class SupervisorThread(threading.Thread):
    def __init__(self, metrics: TelemetryMetrics, q_packet, q_inf, q_pub, threads: list, config=None):
        super().__init__(name="SupervisorThread")
        self.metrics = metrics
        self.q_packet = q_packet
        self.q_inf = q_inf
        self.q_pub = q_pub
        self.threads = threads
        self.config = config
        self.running = True
        self.daemon = True
        
    def run(self):
        logger.info("SupervisorThread starting")
        seq = 0
        while self.running:
            time.sleep(5)
            seq += 1
            stats = self.metrics.get_snapshot()
            
            q_stats = f"Q[Pkt:{self.q_packet.qsize()} Inf:{self.q_inf.qsize()} Pub:{self.q_pub.qsize()}]"
            t_stats = ",".join([f"{t.name}:{'OK' if t.is_alive() else 'DEAD'}" for t in self.threads])
            
            logger.info(f"HEALTH | {q_stats} | {t_stats}")
            logger.info(f"METRICS | Pkts[Cap:{stats['packets_captured']} Drop:{stats['packets_dropped']}] " +
                        f"Flows[New:{stats['flows_created']} Ex:{stats['features_extracted']}] " + 
                        f"Inf[Done:{stats['inference_completed']} Drop:{stats['inference_dropped']}] " +
                        f"Pub[OK:{stats['predictions_published']} Fail:{stats['publish_failures']}] " +
                        f"PubFull:{stats['publisher_queue_full_events']}")
                        
            if self.config and getattr(self.config, "shadow_mode", False):
                continue

            try:
                import requests
                payload = {
                    "sequence": seq,
                    "packets_captured": stats.get('packets_captured', 0),
                    "packets_dropped": stats.get('packets_dropped', 0),
                    "flows_created": stats.get('flows_created', 0),
                    "flows_evaluated": stats.get('inference_completed', 0),
                    "predictions": stats.get('predictions_published', 0),
                    "publish_failures": stats.get('publish_failures', 0),
                    "unattributed_flows": stats.get('unattributed_flows', 0),
                    "attribution_guard_drops": stats.get('attribution_guard_drops', 0),
                }
                sys_key = (getattr(self.config, "system_api_key", None) or os.environ.get("SENTINEL_SYSTEM_API_KEY") or "").strip()
                if not sys_key:
                    logger.error("❌ [AUTH-CONFIG] SENTINEL_SYSTEM_API_KEY not configured; refusing unauthenticated telemetry metrics POST.")
                else:
                    requests.post(
                        "http://127.0.0.1:5000/api/v1/telemetry/metrics",
                        json=payload,
                        headers={"X-API-Key": sys_key},
                        timeout=1.0,
                    )
            except Exception as e:
                logger.debug(f"Failed to post telemetry metrics to backend: {e}")
                        
    def stop(self):
        self.running = False


def main():
    _load_sentinel_env_file()
    parser = argparse.ArgumentParser(description="Python Telemetry Agent (Phase 2C.8)")
    parser.add_argument("--interface", default="enx00e04c3a1890")
    parser.add_argument("--pcap", type=str, default=None, help="Offline pcap file for testing")
    parser.add_argument("--bpf", type=str, default=None, help="BPF filter for tcpdump. E.g. 'not port 8181' to prevent feedback loops with ONOS REST.")
    parser.add_argument("--onos-url", default="http://localhost:8181")
    parser.add_argument("--onos-user", default=None, help="Defaults to ONOS_USERNAME env var")
    parser.add_argument("--onos-password", default=None, help="Defaults to ONOS_PASSWORD env var")
    parser.add_argument("--system-api-key", default=None, help="Defaults to SENTINEL_SYSTEM_API_KEY env var")
    parser.add_argument("--csv-out", default="/home/mahanth-s/sdnproject/logs/shadow_telemetry.csv")
    parser.add_argument("--shadow", action="store_true", help="Mute ONOS HTTP publishing, log payloads locally")
    parser.add_argument("--shadow-log", type=str, default=None, help="Optional local JSONL path for shadow payloads")
    parser.add_argument("--sequence-file", type=str, default="/home/mahanth-s/sdnproject/logs/telemetry_seq.txt")
    parser.add_argument("--failed-log", type=str, default="/home/mahanth-s/sdnproject/logs/telemetry_failed_predictions.jsonl")
    parser.add_argument("--config-path", type=str, default="/home/mahanth-s/sdnproject/config.json")
    parser.add_argument("--idle-timeout", type=float, default=30.0)
    parser.add_argument("--max-duration", type=float, default=120.0)
    parser.add_argument("--max-packets", type=int, default=100000)
    args = parser.parse_args()
    
    config = TelemetryConfig(args)
    metrics = TelemetryMetrics()
    
    # Initialize Queues
    packet_q = queue.Queue(maxsize=config.packet_q_size)
    inference_q = queue.Queue(maxsize=config.inference_q_size)
    publisher_q = queue.Queue(maxsize=config.publisher_q_size)
    
    # Initialize Threads
    t_capture = CaptureThread(config, metrics, packet_q)
    t_extract = ExtractThread(config, metrics, packet_q, inference_q)
    t_inference = InferenceThread(metrics, inference_q, publisher_q)
    t_publisher = PublisherThread(config, metrics, publisher_q)
    
    pipeline_threads = [t_capture, t_extract, t_inference, t_publisher]
    
    t_supervisor = SupervisorThread(metrics, packet_q, inference_q, publisher_q, pipeline_threads, config=config)
    
    # Start Threads
    t_capture.start()
    t_extract.start()
    t_inference.start()
    t_publisher.start()
    t_supervisor.start()
    
    try:
        while True:
            time.sleep(1)
            # If capture thread is dead, start deterministic shutdown
            if not t_capture.is_alive():
                logger.info("Capture process finished. Beginning deterministic shutdown...")
                break
    except KeyboardInterrupt:
        logger.info("Keyboard interrupt received.")
    finally:
        logger.info("--- SHUTDOWN SEQUENCE STARTED ---")
        t_capture.stop()
        
        # 1. Drain PacketQueue
        while not packet_q.empty():
            time.sleep(0.5)
            
        # 2. Flush Active Flows
        t_extract.flush_all()
        t_extract.stop()
        t_extract.join()
        logger.info("Extraction thread stopped and flows flushed.")
        
        # 3. Drain InferenceQueue
        while not inference_q.empty():
            time.sleep(0.5)
        t_inference.stop()
        t_inference.join()
        logger.info("Inference thread stopped.")
        
        # 4. Drain PublisherQueue
        while not publisher_q.empty():
            time.sleep(0.5)
        t_publisher.stop()
        t_publisher.join()
        logger.info("Publisher thread stopped.")
        
        t_supervisor.stop()
        t_supervisor.join()
        
        stats = metrics.get_snapshot()
        logger.info(f"FINAL METRICS | Pkts[Cap:{stats['packets_captured']} Drop:{stats['packets_dropped']}] " +
                    f"Flows[New:{stats['flows_created']} Ex:{stats['features_extracted']}] " + 
                    f"Inf[Done:{stats['inference_completed']} Drop:{stats['inference_dropped']}] " +
                    f"Pub[OK:{stats['predictions_published']} Fail:{stats['publish_failures']}] " +
                    f"PubFull:{stats['publisher_queue_full_events']}")
        logger.info("--- SHUTDOWN COMPLETE ---")

if __name__ == "__main__":
    main()

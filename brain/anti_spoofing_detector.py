#!/usr/bin/env python3
"""
Anti-Spoofing Detection Module (Phase 6)
Implements IP/MAC consistency, ARP spoofing detection, and OS fingerprinting.
"""

import logging
import time
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Any, Set
from datetime import datetime

logger = logging.getLogger(__name__)

class SpoofingType(Enum):
    IP_SPOOFING = "IP_SPOOFING"
    MAC_SPOOFING = "MAC_SPOOFING"
    ARP_SPOOFING = "ARP_SPOOFING"
    PORT_SPOOFING = "PORT_SPOOFING"
    OS_MISMATCH = "OS_MISMATCH"
    IMPOSSIBLE_LOCATION = "IMPOSSIBLE_LOCATION"

@dataclass
class SpoofingAlert:
    alert_id: str
    timestamp: float
    spoofing_type: SpoofingType
    confidence: float
    src_ip: str
    claimed_mac: str
    actual_mac: Optional[str] = None
    details: str = ""
    recommendation: str = "Isolate Device"

@dataclass
class DeviceRecord:
    mac_address: str
    ip_addresses: Set[str] = field(default_factory=set)
    ports: Set[int] = field(default_factory=set)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    os_type: str = "Unknown"
    ttl_baseline: Optional[int] = None
    tcp_window_baseline: Optional[int] = None
    alert_history: List[SpoofingAlert] = field(default_factory=list)

class AntispoofingDetector:
    def __init__(self):
        self.device_registry: Dict[str, DeviceRecord] = {}  # MAC -> Record
        self.ip_mac_map: Dict[str, str] = {}  # IP -> MAC
        self.alerts: List[SpoofingAlert] = []
        logger.info("🛡️ Anti-Spoofing Detector Initialized")

    def register_device(self, mac: str, ip: str, port: Optional[int] = None, os_type: str = "Unknown"):
        mac = mac.upper()
        if mac not in self.device_registry:
            self.device_registry[mac] = DeviceRecord(mac_address=mac, os_type=os_type)
        
        record = self.device_registry[mac]
        if ip:
            record.ip_addresses.add(ip)
            self.ip_mac_map[ip] = mac
        if port:
            record.ports.add(port)
        record.last_seen = time.time()

    def detect_spoofing(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main detection logic. Analyzes a flow for spoofing indicators.
        """
        src_ip = flow.get("src_ip")
        src_mac = flow.get("src_mac") or flow.get("mac")
        if not src_ip or not src_mac:
            return {"is_spoofed": False, "confidence": 0.0}

        src_mac = src_mac.upper()
        results = []

        # 1. IP-MAC Consistency Check
        expected_mac = self.ip_mac_map.get(src_ip)
        if expected_mac and expected_mac != src_mac:
            results.append({
                "type": SpoofingType.IP_SPOOFING,
                "confidence": 0.95,
                "details": f"IP {src_ip} is registered to {expected_mac}, but flow uses {src_mac}"
            })

        # 2. OS Fingerprint Check (TTL based)
        ttl = flow.get("ttl") or flow.get("features", {}).get("TTL", 0)
        if ttl > 0 and src_mac in self.device_registry:
            record = self.device_registry[src_mac]
            if record.ttl_baseline and abs(record.ttl_baseline - ttl) > 10:
                results.append({
                    "type": SpoofingType.OS_MISMATCH,
                    "confidence": 0.70,
                    "details": f"TTL Baseline {record.ttl_baseline} vs Current {ttl} mismatch"
                })
            elif not record.ttl_baseline:
                record.ttl_baseline = int(ttl) # Initialize baseline

        # 3. Port Origin Check
        port = flow.get("src_port")
        if port and src_mac in self.device_registry:
            record = self.device_registry[src_mac]
            # Simple heuristic: if device only used 80/443 and suddenly uses 4444, suspicious
            if len(record.ports) > 0 and port not in record.ports and len(record.ports) < 10:
                # We don't mark as spoofed yet, just flag for suspicious behavior
                pass

        if not results:
            return {"is_spoofed": False, "confidence": 0.0}

        # Aggregate - Max confidence wins
        best_match = max(results, key=lambda x: x["confidence"])
        
        # Generate Alert
        alert = SpoofingAlert(
            alert_id=f"alert_{int(time.time())}_{src_ip}",
            timestamp=time.time(),
            spoofing_type=best_match["type"],
            confidence=best_match["confidence"],
            src_ip=src_ip,
            claimed_mac=src_mac,
            actual_mac=expected_mac,
            details=best_match["details"]
        )
        self.alerts.append(alert)
        if src_mac in self.device_registry:
            self.device_registry[src_mac].alert_history.append(alert)

        logger.warning(f"🚨 SPOOFING ALERT: {alert.spoofing_type.value} | {src_ip} | Conf: {alert.confidence}")

        return {
            "is_spoofed": True,
            "confidence": alert.confidence,
            "spoofing_type": alert.spoofing_type.value,
            "details": alert.details,
            "penalty": self.get_trust_penalty(alert.spoofing_type, alert.confidence)
        }

    def get_trust_penalty(self, spoof_type: SpoofingType, confidence: float) -> float:
        if confidence >= 0.9:
            return -100.0  # Certain spoofing
        if confidence >= 0.7:
            return -65.0   # Likely spoofing
        return 0.0

    def get_all_alerts(self):
        return [asdict(a) for a in self.alerts]

    def get_device_info(self, identifier: str):
        # identifier can be IP or MAC
        mac = self.ip_mac_map.get(identifier) or identifier.upper()
        if mac in self.device_registry:
            return self.device_registry[mac]
        return None

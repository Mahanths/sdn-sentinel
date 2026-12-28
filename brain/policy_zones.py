#!/usr/bin/env python3
"""
SDN Sentinel — Phase 8 Multi-Zone Policy Engine
Defines dynamic trust zones and IP-to-zone mapping for multi-tenant SDN orchestration.
"""

import logging
from enum import Enum
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

class SecurityZone(Enum):
    TRUSTED = "trusted"
    GUEST = "guest"
    QUARANTINE = "quarantine"
    HONEYPOT = "honeypot"
    INFRASTRUCTURE = "infrastructure"

class PolicyZoneManager:
    def __init__(self):
        # zone_id -> {ips: set, rules: list}
        self.zones = {
            SecurityZone.TRUSTED: {"ips": set(), "priority": 100},
            SecurityZone.GUEST: {"ips": set(), "priority": 50},
            SecurityZone.QUARANTINE: {"ips": set(), "priority": 10},
            SecurityZone.HONEYPOT: {"ips": set(), "priority": 0},
            SecurityZone.INFRASTRUCTURE: {"ips": set(), "priority": 1000}
        }
        self.ip_zone_map: Dict[str, SecurityZone] = {}

    def assign_ip_to_zone(self, ip: str, zone: SecurityZone):
        """Maps a device IP to a specific security zone."""
        # Remove from old zone if exists
        if ip in self.ip_zone_map:
            old_zone = self.ip_zone_map[ip]
            self.zones[old_zone]["ips"].discard(ip)
        
        # Add to new zone
        self.ip_zone_map[ip] = zone
        self.zones[zone]["ips"].add(ip)
        logger.info(f"🌐 [ZONE-ASSIGN] IP={ip} assigned to {zone.value}")

    def get_zone_for_ip(self, ip: str) -> SecurityZone:
        """Returns the security zone for a given IP, defaulting to GUEST."""
        return self.ip_zone_map.get(ip, SecurityZone.GUEST)

    def get_zone_ips(self, zone: SecurityZone) -> List[str]:
        """Returns all IPs assigned to a specific zone."""
        return list(self.zones.get(zone, {}).get("ips", []))

# Global Policy Zone Instance
policy_zones = PolicyZoneManager()

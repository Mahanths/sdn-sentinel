#!/usr/bin/env python3
"""
SDN Sentinel — Tiered Health Manager & Multi-Factor Scoring (Phase 3 / Task 3.2)
Computes granular 0–100 health scores across 6 core subsystems:
Infrastructure, Controller, OpenFlow, Database, Backend, and Dashboard.
Calculates weighted overall health score and assigns qualitative operational state.
"""

import os
import sqlite3
import socket
import logging
import requests
from typing import Dict, Any, Tuple, Optional
from datetime import datetime, timezone
from brain.bootstrap.context import BootstrapContext
from brain.validation.invariants import (
    check_ovs_bridge_exists,
    check_ovs_controller_connected,
    check_onos_rest_reachable,
    check_onos_karaf_responsive,
    check_onos_port_6653_listening,
    check_backend_api_responding,
    check_backend_queue_depth
)

logger = logging.getLogger(__name__)

class HealthManager:
    """
    Evaluates tiered health scores across all control plane layers.
    """
    def __init__(self, context: Optional[BootstrapContext] = None):
        self.context = context or BootstrapContext()
        self.db_path = "sdnsentinel.db"

    def compute_infrastructure_score(self) -> float:
        score = 0.0
        if check_ovs_bridge_exists()[0]:
            score += 33.3
        # Check veth interfaces
        if os.path.exists("/sys/class/net/ovs-wan") and os.path.exists("/sys/class/net/ovs-router"):
            score += 33.3
            
        # Check DHCP
        from brain.validation.invariants import run_cmd
        _, _, code_svc = run_cmd("systemctl is-active --quiet dnsmasq 2>/dev/null")
        if code_svc == 0:
            score += 33.4
        elif getattr(self.context, 'simulation_mode', False):
            score += 33.4
            
        return min(100.0, score)

    def compute_controller_score(self) -> float:
        score = 0.0
        if check_onos_rest_reachable()[0]:
            score += 50.0
        if check_onos_karaf_responsive()[0]:
            score += 50.0
        return score

    def compute_openflow_score(self) -> float:
        score = 0.0
        if check_onos_port_6653_listening()[0]:
            score += 30.0
        if check_ovs_controller_connected()[0]:
            score += 40.0
        # Check switch discovery
        onos_user = (os.environ.get("ONOS_USERNAME") or "").strip()
        onos_pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
        if onos_user and onos_pw:
            try:
                resp = requests.get("http://127.0.0.1:8181/onos/v1/devices", auth=(onos_user, onos_pw), timeout=2)
                if resp.status_code == 200:
                    for dev in resp.json().get("devices", []):
                        if dev.get("id") == "of:0000000000000001" and dev.get("available") and dev.get("role") == "MASTER":
                            score += 30.0
                            break
            except Exception:
                pass
        else:
            logger.error("❌ [HEALTH-MANAGER] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
        return score

    def compute_database_score(self) -> float:
        if not os.path.exists(self.db_path):
            return 0.0
        try:
            conn = sqlite3.connect(self.db_path, timeout=2)
            cursor = conn.cursor()
            cursor.execute("PRAGMA integrity_check;")
            res = cursor.fetchone()
            conn.close()
            if res and res[0] == "ok":
                return 100.0
            return 50.0
        except Exception:
            return 0.0

    def compute_backend_score(self) -> float:
        score = 0.0
        if check_backend_api_responding()[0]:
            score += 50.0
        if check_backend_queue_depth()[0]:
            score += 50.0
        return score

    def compute_dashboard_score(self) -> float:
        try:
            with socket.create_connection(("127.0.0.1", 5173), timeout=2):
                return 100.0
        except Exception:
            return 0.0

    def compute_overall_health(self) -> Dict[str, Any]:
        """
        Computes all tiered scores, calculates weighted average, and maps qualitative state.
        """
        infra = self.compute_infrastructure_score()
        ctrl = self.compute_controller_score()
        of = self.compute_openflow_score()
        db = self.compute_database_score()
        back = self.compute_backend_score()
        dash = self.compute_dashboard_score()
        
        # Weighted Distribution:
        # OpenFlow: 25%, Controller: 20%, Backend: 20%, Infrastructure: 15%, Database: 10%, Dashboard: 10%
        overall = round(
            (infra * 0.15) + (ctrl * 0.20) + (of * 0.25) + (db * 0.10) + (back * 0.20) + (dash * 0.10),
            1
        )
        
        # Qualitative State mapping
        if overall >= 95.0:
            state = "Excellent"
        elif overall >= 90.0:
            state = "Healthy"
        elif overall >= 80.0:
            state = "Warning"
        elif overall >= 60.0:
            state = "Degraded"
        else:
            state = "Critical"
            
        # Hard failure override: if OpenFlow or Controller is 0, cap overall state at Critical
        if of == 0.0 or ctrl == 0.0:
            state = "Critical"
            overall = min(overall, 59.0)
            
        self.context.update_state(health_score=overall)
        
        return {
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "overall_score": overall,
            "qualitative_state": state,
            "subsystems": {
                "infrastructure": infra,
                "controller": ctrl,
                "openflow": of,
                "database": db,
                "backend": back,
                "dashboard": dash
            }
        }

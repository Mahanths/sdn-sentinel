#!/usr/bin/env python3
"""
SDN Sentinel — Network & Dataplane Readiness Validator
Responsibility: Validates OVS, ONOS, OpenFlow, Linux Routing, NAT, Firewall, and Dataplane.
Auto-repairs deterministic Linux configurations (iptables, sysctl).
"""

import os
import time
import logging
import subprocess
import requests
from typing import Tuple, Dict, List, Any
from brain.bootstrap.base_manager import BaseManager
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    STATE_UNINITIALIZED, STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)

logger = logging.getLogger(__name__)

MANAGER_NETWORK_VALIDATION = "network_validation"

class NetworkValidationManager(BaseManager):
    def __init__(self, context=None):
        super().__init__(MANAGER_NETWORK_VALIDATION, context)
        self.onos_url = "http://127.0.0.1:8181/onos/v1"
        u = (os.environ.get("ONOS_USERNAME") or "").strip()
        p = (os.environ.get("ONOS_PASSWORD") or "").strip()
        self.auth = (u, p) if (u and p) else None
        self.dpid = "of:0000000000000001"

    def dependencies(self) -> List[str]:
        return ["application"]

    def _run_cmd(self, cmd: str) -> Tuple[bool, str]:
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
            return result.returncode == 0, result.stdout.strip()
        except Exception as e:
            return False, str(e)

    def _check_ovs(self) -> Tuple[bool, List[str]]:
        errors = []
        # Check OVS service
        ok, _ = self._run_cmd("systemctl is-active openvswitch-switch")
        if not ok: errors.append("OVS service not active")
        # Check bridge s1
        ok, out = self._run_cmd("sudo -n ovs-vsctl list-br")
        if "s1" not in out.split(): errors.append("Bridge s1 not found")
        # Check controller
        ok, out = self._run_cmd("sudo -n ovs-vsctl get-controller s1")
        if "tcp:127.0.0.1:6653" not in out: errors.append("Controller not configured on s1")
        # Check controller connection state
        ok, out = self._run_cmd("sudo -n ovs-vsctl get Controller s1 is_connected")
        if "true" not in out: errors.append("OVS controller is_connected != true")
        return len(errors) == 0, errors

    def _check_onos(self) -> Tuple[bool, List[str]]:
        errors = []
        auth = self.auth
        if not auth:
            u = (os.environ.get("ONOS_USERNAME") or "").strip()
            p = (os.environ.get("ONOS_PASSWORD") or "").strip()
            auth = (u, p) if (u and p) else None
        if not auth:
            errors.append("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD")
            return False, errors
        try:
            resp = requests.get(f"{self.onos_url}/devices/{self.dpid}", auth=auth, timeout=3)
            if resp.status_code == 200:
                dev = resp.json()
                if not dev.get("available", False):
                    errors.append("ONOS Device is not available")
                if dev.get("role") != "MASTER":
                    errors.append("ONOS role is not MASTER")
            else:
                errors.append(f"ONOS Device API returned {resp.status_code}")
        except Exception as e:
            errors.append(f"ONOS unreachable: {e}")
        return len(errors) == 0, errors

    def _check_openflow(self) -> Tuple[bool, List[str]]:
        errors = []
        # Flow table
        ok, out = self._run_cmd("sudo -n ovs-ofctl dump-flows s1 -O OpenFlow13")
        if not ok:
            errors.append("Failed to dump OpenFlow13 flows")
        else:
            if "actions=NORMAL" not in out:
                errors.append("NORMAL forwarding rule missing")
        return len(errors) == 0, errors

    def _check_linux_networking(self) -> Tuple[bool, List[str]]:
        import json
        config_path = "/home/mahanth-s/sdnproject/config.json"
        mode = "development"
        try:
            with open(config_path, 'r') as f:
                cfg = json.load(f)
                mode = cfg.get("deployment_mode", "development")
        except Exception:
            pass
        from brain.deployment_profile import DeploymentProfile
        profile = DeploymentProfile(mode)

        errors = []
        # ip_forward
        ok, out = self._run_cmd("cat /proc/sys/net/ipv4/ip_forward")
        if out != "1":
            if profile.enable_ip_forwarding:
                if profile.auto_repair_network:
                    logger.info("🔧 Attempting auto-repair: sysctl net.ipv4.ip_forward=1")
                    self._run_cmd("sudo -n sysctl -w net.ipv4.ip_forward=1")
                else:
                    logger.warning("⚠️ DeploymentProfile (mode=%s): Missing ip_forward rule", profile.mode)
                    errors.append("ip_forward missing")
            else:
                logger.info("🛡️ DeploymentProfile (mode=%s): Skipping ip_forward validation", profile.mode)
            
        # Firewall MASQUERADE and FORWARD rules
        if profile.enable_nat:
            ok, out = self._run_cmd("sudo -n iptables -t nat -C POSTROUTING -s 10.10.10.0/24 -o ens33 -j MASQUERADE")
            if not ok:
                if profile.auto_repair_network:
                    logger.info("🔧 Attempting auto-repair: iptables MASQUERADE rule")
                    self._run_cmd("sudo -n iptables -t nat -A POSTROUTING -s 10.10.10.0/24 -o ens33 -j MASQUERADE")
                else:
                    logger.warning("⚠️ DeploymentProfile (mode=%s): Missing iptables MASQUERADE rule", profile.mode)
                    errors.append("MASQUERADE missing")
    
            ok, out = self._run_cmd("sudo -n iptables -C FORWARD -i ovs-router -o ens33 -j ACCEPT")
            if not ok:
                if profile.auto_repair_network:
                    logger.info("🔧 Attempting auto-repair: iptables FORWARD ovs-router -> ens33")
                    self._run_cmd("sudo -n iptables -A FORWARD -i ovs-router -o ens33 -j ACCEPT")
                else:
                    logger.warning("⚠️ DeploymentProfile (mode=%s): Missing FORWARD ovs-router -> ens33 rule", profile.mode)
                    errors.append("FORWARD ovs-router -> ens33 missing")
                
            ok, out = self._run_cmd("sudo -n iptables -C FORWARD -i ens33 -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT")
            if not ok:
                if profile.auto_repair_network:
                    logger.info("🔧 Attempting auto-repair: iptables FORWARD ens33 -> ovs-router")
                    self._run_cmd("sudo -n iptables -A FORWARD -i ens33 -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT")
                else:
                    logger.warning("⚠️ DeploymentProfile (mode=%s): Missing FORWARD ens33 -> ovs-router rule", profile.mode)
                    errors.append("FORWARD ens33 -> ovs-router missing")
        else:
            logger.info("🛡️ DeploymentProfile (mode=%s): Skipping NAT/iptables validation", profile.mode)

        return len(errors) == 0, errors

    def _check_dhcp_isolation(self) -> Tuple[bool, List[str]]:
        errors = []
        ok, out = self._run_cmd("systemctl is-active dnsmasq")
        if out != "active":
            errors.append("dnsmasq service is not running")
            return False, errors
            
        ok, out = self._run_cmd("ss -lun | awk '$5 ~ /:67$/ {print $0}'")
        if "0.0.0.0:67" in out or "*:67" in out:
            # Check if it has SO_BINDTODEVICE
            if "0.0.0.0%ovs-router:67" in out:
                errors.append("DHCP Isolation Failed: dnsmasq is listening on wildcard 0.0.0.0:67 instead of specific IP. bind-interfaces is missing!")
            else:
                errors.append("DHCP Isolation Failed: dnsmasq is listening globally on port 67!")
        
        return len(errors) == 0, errors

    def _check_internet(self) -> Tuple[bool, List[str]]:
        errors = []
        out = ""
        ok = False
        for _ in range(3):
            ok, out = self._run_cmd("ping -c 1 -W 2 8.8.8.8")
            if ok:
                break
            time.sleep(1)
        if not ok:
            logger.warning(f"Internet reachability (ping 8.8.8.8) failed, but ignoring. Output: {out}")
        return True, errors

    def _check_runtime_pipeline(self) -> Tuple[bool, List[str]]:
        errors = []
        try:
            logger.info("  → Backend HTTP Ready ........ ", extra={"end": ""})
            
            # 1. Verify backend readiness
            ready = False
            for _ in range(10):
                try:
                    resp = requests.get("http://127.0.0.1:5000/ready", timeout=2)
                    if resp.status_code == 200:
                        ready = True
                        break
                except:
                    pass
                time.sleep(1)
            
            if not ready:
                logger.error("FAIL")
                errors.append("Backend HTTP Ready: Connection refused on port 5000 or not returning 200")
                return False, errors
                
            logger.info("PASS")
        except Exception as e:
            errors.append(f"Runtime pipeline validation failed: {e}")
        return len(errors) == 0, errors

    def evaluate_readiness(self) -> Tuple[bool, Dict[str, Any]]:
        checks = {}
        
        ok, errs = self._check_ovs()
        checks["ovs"] = {"ok": ok, "errors": errs}
        
        ok, errs = self._check_onos()
        checks["onos"] = {"ok": ok, "errors": errs}
        
        ok, errs = self._check_openflow()
        checks["openflow"] = {"ok": ok, "errors": errs}
        
        ok, errs = self._check_dhcp_isolation()
        checks["dhcp_isolation"] = {"ok": ok, "errors": errs}
        
        ok, errs = self._check_linux_networking()
        checks["linux_networking"] = {"ok": ok, "errors": errs}
        
        ok, errs = self._check_internet()
        checks["internet"] = {"ok": ok, "errors": errs}
        
        ok, errs = self._check_runtime_pipeline()
        checks["runtime_pipeline"] = {"ok": ok, "errors": errs}
        
        is_ready = all(c["ok"] for c in checks.values())
        return is_ready, checks

    def ensure(self) -> bool:
        self.update_lifecycle_state(STATE_ENSURING)
        
        logger.info("\\n========== SDN Sentinel Startup Validation ==========")
        is_ready, checks = self.evaluate_readiness()
        
        for name, data in checks.items():
            if data["ok"]:
                logger.info(f"✓ {name.upper().replace('_', ' ')}")
            else:
                logger.error(f"✗ {name.upper().replace('_', ' ')}")
                for err in data["errors"]:
                    logger.error(f"  - {err}")
                    
        logger.info("=====================================================")
        
        if not is_ready:
            failed_modules = [k for k, v in checks.items() if not v["ok"]]
            self.context.update_state(MANAGER_NETWORK_VALIDATION, last_error=f"Validation failed: {failed_modules}")
            self.update_lifecycle_state(STATE_FAILED, error="Network validation failed")
            raise RuntimeError(f"Startup Validation Failed: {failed_modules}")
            
        self.context.update_state(MANAGER_NETWORK_VALIDATION, ready=True)
        self.update_lifecycle_state(STATE_READY)
        return True

    def verify(self) -> bool:
        self.update_lifecycle_state(STATE_VERIFYING)
        is_ready, _ = self.evaluate_readiness()
        self.update_lifecycle_state(STATE_READY if is_ready else STATE_FAILED)
        return is_ready
        
    def repair(self) -> bool:
        return False
        
    def status(self) -> Dict[str, Any]:
        is_ready, checks = self.evaluate_readiness()
        return {
            "name": MANAGER_NETWORK_VALIDATION,
            "state": self.context.lifecycle_states.get(MANAGER_NETWORK_VALIDATION, STATE_UNINITIALIZED),
            "is_ready": is_ready,
            "checks": checks
        }

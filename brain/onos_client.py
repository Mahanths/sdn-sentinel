#!/usr/bin/env python3
"""
SDN Sentinel — Native ONOS Enforcement Client (Phase 4/7)
Implements real-time SDN policy enforcement via ONOS REST API.
Programs OpenFlow rules to Block, Monitor, Isolate, or Rate-Limit traffic.
Supports OpenFlow meters for bandwidth throttling and default NORMAL
forwarding to prevent internet blackholing.
"""

import os
import json
import logging
import math
import threading
import requests
import time
import subprocess
import ipaddress
import base64
import hashlib
import hmac
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

def normalize_mac_canonical(mac: str) -> str:
    """Returns MAC in canonical 00:e0:4c:3a:18:90 format (lowercase, colon-separated)."""
    if not mac:
        return ""
    cleaned = mac.replace(":", "").replace("-", "").strip().lower()
    if len(cleaned) != 12:
        return cleaned
    return ":".join(cleaned[i:i+2] for i in range(0, 12, 2))

# Authoritative Enforcement Priorities (Phase 7.4)
PRIORITY_BLOCK = 40000
PRIORITY_QUARANTINE = 40000
PRIORITY_ISOLATE = 40000
PRIORITY_REDIRECT = 35000
PRIORITY_MIRROR = 30000
PRIORITY_DECEPTION = 25000
PRIORITY_RATE_LIMIT = 22000
PRIORITY_MONITOR = 20000
PRIORITY_DEFAULT_NORMAL = 10      # Lowest priority — baseline forwarding

# Default meter rate for bandwidth throttling (KB/s)
DEFAULT_METER_RATE_KBPS = 128     # ~1 Mbps

# Protected Identities (Hard Safety Block - Phase 7A)
GATEWAY_IP = "10.10.10.1"
GATEWAY_MAC = "6e:8c:20:2a:6f:11"
VALID_MANUAL_THROTTLE_RATES = (512, 1000, 5000)

# DEC-P2-01: Retain fallback protection for both 50:d4:f7:72:be:cd and 00:00:00:00:00:fe alongside protected-assets.json entries.
PROTECTED_IDENTITIES = {
    "127.0.0.1", "10.0.0.100", "192.168.0.1",
    "onos", "controller", "172.17.0.1", "192.168.29.1", GATEWAY_IP,
    "10.10.10.254", "50:d4:f7:72:be:cd", "00:00:00:00:00:fe",
    "00:00:00:00:00:02", "00:00:00:00:00:03", GATEWAY_MAC
}

def _read_gateway_router_mac() -> Optional[str]:
    """Read live ovs-router interface MAC if present, without running commands."""
    try:
        with open("/sys/class/net/ovs-router/address", "r") as f:
            raw = f.read().strip()
            return normalize_mac_canonical(raw) if raw else None
    except Exception:
        return None

def is_protected_identity(ip: Optional[str] = None, mac: Optional[str] = None) -> bool:
    """True when IP or MAC resolves to protected infrastructure or gateway 10.10.10.1."""
    ip_norm = str(ip).strip() if ip else ""
    if ip_norm and ip_norm in PROTECTED_IDENTITIES:
        return True
    mac_norm = normalize_mac_canonical(mac) if mac else ""
    if mac_norm and mac_norm in PROTECTED_IDENTITIES:
        return True
    live_gw_mac = _read_gateway_router_mac()
    if mac_norm and live_gw_mac and mac_norm == live_gw_mac:
        return True
    return False

SENTINEL_COOKIE_NAMESPACE = 0x4700000000000000

class ONOSController:
    """
    Native SDN Enforcement Interface.
    Communicates with ONOS Intent/Flow APIs to program network behavior.
    """

    def __init__(self, onos_ip: str = "127.0.0.1", onos_port: int = 8181, enabled: bool = True):
        self.onos_ip = onos_ip
        self.onos_port = onos_port
        self.base_url = f"http://{onos_ip}:{onos_port}/onos/v1"
        onos_user = (os.environ.get("ONOS_USERNAME") or "").strip()
        onos_pass = (os.environ.get("ONOS_PASSWORD") or "").strip()
        self.auth = (onos_user, onos_pass) if (onos_user and onos_pass) else None
        self.enabled = enabled
        self.session = requests.Session()
        if self.auth:
            self.session.auth = self.auth
        self.session.headers.update({"Accept": "application/json"})
        self.last_dispatch_result = {}
        
        # State tracking for installed rules (Requirement 6 mapping)
        self._state_lock = threading.RLock()
        self.active_policies = {} # ip -> {flowId, deviceId, state} (flat; no recursive prev_policy chain)
        self.pending_policies_by_ip = {} # ip -> pending metadata snapshot
        self._dispatch_seq_by_ip = {} # ip -> monotonic dispatch sequence (PG-02 / R09.2-L5)
        self._committed_seq_by_ip = {} # ip -> highest committed monotonic sequence
        self.last_pending_policy = None
        self.use_onos_api = enabled

        # Circuit Breaker & Failover State
        self.circuit_breaker_state = "CLOSED"
        self.consecutive_failures = 0
        self.last_failure_time = 0

        # Device ID Mapping Cache
        self.switch_to_dpid_cache = {}
        self.last_cache_refresh = 0
        self._bridge_mappings = {}

        # Connection Caching
        self._cached_connection_status = None
        self._last_connection_test_time = 0
        
        # REST Request Accounting (Phase 1 / Task 2.2)
        self.request_counts = {
            "/devices": 0,
            "/hosts": 0,
            "/flows": 0,
            "/configuration": 0,
            "other": 0,
            "failures": 0
        }
        self.last_accounting_log_time = time.time()
        
        if self.enabled:
            logger.info(f"🛡️ [ONOS-CLIENT] SDN Enforcement initialized: {onos_ip}:{onos_port}")
            self._refresh_device_cache(force=True)

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        """
        Hardened request wrapper with circuit breaker, timeout, retries, and leader failover.
        """
        now = time.time()
        if now - self.last_accounting_log_time >= 60.0:
            logger.info(f"📊 [REST-ACCOUNTING] /devices: {self.request_counts['/devices']} | /hosts: {self.request_counts['/hosts']} | /flows: {self.request_counts['/flows']} | /configuration: {self.request_counts['/configuration']} | other: {self.request_counts['other']} | Failures: {self.request_counts['failures']}")
            for k in self.request_counts:
                self.request_counts[k] = 0
            self.last_accounting_log_time = now

        cat = "other"
        if path.startswith("/devices"): cat = "/devices"
        elif path.startswith("/hosts"): cat = "/hosts"
        elif path.startswith("/flows") or path.startswith("/meters"): cat = "/flows"
        elif path.startswith("/configuration"): cat = "/configuration"

        if self.circuit_breaker_state == "OPEN":
            if now - self.last_failure_time > 30:
                logger.warning("🔌 [CIRCUIT-BREAKER] Cooldown expired. Attempting probe connection (HALF-OPEN).")
                self.circuit_breaker_state = "HALF-OPEN"
            else:
                self.request_counts["failures"] += 1
                raise Exception("🔌 [CIRCUIT-BREAKER] Circuit is OPEN. Blocking request to ONOS.")

        if "timeout" not in kwargs:
            kwargs["timeout"] = (5, 10)  # 5s connect, 10s read

        if not self.auth and not getattr(self.session, "auth", None):
            self.request_counts["failures"] += 1
            raise RuntimeError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")

        attempts = 3
        last_ex = None
        for attempt in range(attempts):
            try:
                if path.startswith("http://") or path.startswith("https://"):
                    url = path
                elif path.startswith("/onos/sdnsentinel"):
                    base = self.base_url.replace("/onos/v1", "")
                    url = f"{base}{path}"
                else:
                    url = f"{self.base_url}{path}"
                resp = self.session.request(method, url, **kwargs)
                
                # Check for successful response
                if resp.status_code < 500:
                    self.consecutive_failures = 0
                    if self.circuit_breaker_state == "HALF-OPEN":
                        logger.info("🔌 [CIRCUIT-BREAKER] Probe succeeded. Circuit is CLOSED.")
                        self.circuit_breaker_state = "CLOSED"
                    self.request_counts[cat] += 1
                    return resp
                    
                # [RCA-007 / RCA-004] Distinguish retryable vs non-retryable 500 errors
                if resp.status_code == 500:
                    try:
                        err_json = resp.json()
                        msg = str(err_json.get("message", "")).lower()
                        # If the error is a validation failure from the custom app (missing fields, malformed, etc.)
                        # Do not retry, as retrying will always fail and consume time.
                        if "cannot be null" in msg or "invalid json" in msg or "malformed" in msg:
                            logger.warning(f"⚠️ [ONOS-API-ERROR] Non-retryable Validation Error (HTTP 500): {resp.text}")
                            return resp
                    except Exception:
                        pass
                
                logger.warning(f"⚠️ [ONOS-API-ERROR] HTTP {resp.status_code} (attempt {attempt+1}/{attempts})")
                last_ex = Exception(f"HTTP {resp.status_code}: {resp.text}")
            except Exception as e:
                logger.warning(f"⚠️ [ONOS-CONN-ERROR] {e} (attempt {attempt+1}/{attempts})")
                last_ex = e
                
            self._handle_failover()
            time.sleep(1.0 * (attempt + 1))

        self.consecutive_failures += 1
        self.request_counts["failures"] += 1
        self.last_failure_time = now
        if self.consecutive_failures >= 5:
            logger.critical("🔌 [CIRCUIT-BREAKER] 5 consecutive failures. Circuit is now OPEN.")
            self.circuit_breaker_state = "OPEN"
            
        raise last_ex

    def _handle_failover(self):
        """Attempts to find the current ONOS leader by querying the cluster endpoint."""
        try:
            resp = self.session.get(f"http://{self.onos_ip}:{self.onos_port}/onos/v1/cluster", timeout=3)
            if resp.status_code == 200:
                nodes = resp.json().get("nodes", [])
                for node in nodes:
                    ip = node.get("ip")
                    if ip and node.get("status") == "ACTIVE":
                        new_url = f"http://{ip}:{self.onos_port}/onos/v1"
                        if new_url != self.base_url:
                            logger.info(f"🔄 [FAILOVER] Switching ONOS endpoint to active cluster node: {ip}")
                            self.base_url = new_url
                            self.switch_to_dpid_cache.clear()
                            self._bridge_mappings.clear()
                            return
        except Exception as e:
            logger.debug(f"[FAILOVER-DISCOVERY-FAILED] {e}")

    def _refresh_device_cache(self, force: bool = False):
        """Refreshes switch/device cache from ONOS and invalidates old mapping."""
        now = time.time()
        if not force and now - self.last_cache_refresh < 30:
            return
            
        try:
            resp = self.request("GET", "/devices", timeout=3)
            if resp.status_code == 200:
                devices = resp.json().get("devices", [])
                new_cache = {}
                for dev in devices:
                    dev_id = dev.get("id")
                    chassis_id = dev.get("chassisId")
                    available = dev.get("available", True)
                    if dev_id:
                        new_cache[dev_id] = {
                            "chassis_id": chassis_id,
                            "available": available,
                            "annotations": dev.get("annotations", {})
                        }
                self.switch_to_dpid_cache = new_cache
                self.last_cache_refresh = now
                logger.info(f"🔄 [ONOS-CACHE] Refreshed {len(new_cache)} devices from ONOS.")
                # Phase 2.6: Opportunistic meter cleanup on cache refresh
                for dev_id in self.switch_to_dpid_cache:
                    self.cleanup_orphan_meters(dev_id)
        except Exception as e:
            logger.error(f"❌ [ONOS-CACHE-REFRESH-FAILED] {e}")

    def cleanup_orphan_meters(self, dev_id: str, min_age_s: float = 30.0) -> None:
        """
        R09-04: Safe Orphan Meter Reconciliation.
        - Never deletes PENDING_ADD or PENDING_REMOVE meters.
        - Requires verified age > min_age_s (default 30s) via meter 'life' field.
        - Verifies actual flow treatment instructions structurally.
        - Fails closed (zero deletions) if ONOS meter or flow queries fail or are incomplete.
        """
        if not self.use_onos_api:
            return

        try:
            m_resp = self.session.get(f"{self.base_url}/meters/{dev_id}", timeout=3)
            if m_resp.status_code != 200:
                logger.debug(f"[METER-CLEANUP] Skipping {dev_id}: meter query HTTP {m_resp.status_code}")
                return
            meters_payload = m_resp.json()
            if not isinstance(meters_payload, dict) or "meters" not in meters_payload:
                logger.warning(f"[METER-CLEANUP] Failing closed on {dev_id}: malformed meter inventory payload")
                return
            meters = meters_payload.get("meters")
            if not isinstance(meters, list):
                logger.warning(f"[METER-CLEANUP] Failing closed on {dev_id}: 'meters' is not a list")
                return

            target_apps = {"org.sdnsentinel.security", "org.onosproject.rest"}
            suspect_meters = set()
            for m in meters:
                if not isinstance(m, dict):
                    continue
                m_id = str(m.get("id"))
                app_id = m.get("appId")
                m_state = str(m.get("state") or "").upper()
                if app_id not in target_apps:
                    continue
                if m_state != "ADDED":
                    logger.debug(f"[METER-CLEANUP] Skip meter {m_id} on {dev_id}: non-ADDED state={m_state}")
                    continue
                # R10-M5: Fail safe when referenceCount is missing/None/invalid (never assume 0).
                raw_ref_cnt = m.get("referenceCount")
                if raw_ref_cnt is None:
                    logger.debug(f"[METER-CLEANUP] Skip meter {m_id} on {dev_id}: missing referenceCount")
                    continue
                try:
                    ref_cnt = int(raw_ref_cnt)
                except (TypeError, ValueError):
                    logger.debug(f"[METER-CLEANUP] Skip meter {m_id} on {dev_id}: invalid referenceCount={raw_ref_cnt!r}")
                    continue
                if ref_cnt > 0:
                    continue
                raw_life = m.get("life")
                try:
                    age_s = float(raw_life) if raw_life is not None else -1.0
                except (TypeError, ValueError):
                    age_s = -1.0
                # R10-M5: Reject NaN/Inf and non-positive or young ages.
                if not (math.isfinite(age_s) and age_s > min_age_s):
                    logger.debug(f"[METER-CLEANUP] Skip meter {m_id} on {dev_id}: age={age_s}s <= {min_age_s}s (or unknown/non-finite)")
                    continue
                suspect_meters.add(m_id)

            if not suspect_meters:
                return

            f_resp = self.session.get(f"{self.base_url}/flows/{dev_id}", timeout=3)
            if f_resp.status_code != 200:
                logger.warning(f"[METER-CLEANUP] Failing closed on {dev_id}: flow query HTTP {f_resp.status_code}")
                return
            flows_payload = f_resp.json()
            if not isinstance(flows_payload, dict) or "flows" not in flows_payload:
                logger.warning(f"[METER-CLEANUP] Failing closed on {dev_id}: malformed flow inventory payload")
                return
            flows_list = flows_payload.get("flows")
            if not isinstance(flows_list, list):
                logger.warning(f"[METER-CLEANUP] Failing closed on {dev_id}: 'flows' is not a list")
                return

            referenced_meters = set()
            for flow in flows_list:
                if not isinstance(flow, dict):
                    continue
                treatment = flow.get("treatment") or {}
                if not isinstance(treatment, dict):
                    continue
                # R10-M5: Inspect both immediate instructions and deferred instructions, plus snake_case meter_id.
                for inst_group in (treatment.get("instructions") or [], treatment.get("deferred") or []):
                    if not isinstance(inst_group, list):
                        continue
                    for inst in inst_group:
                        if not isinstance(inst, dict):
                            continue
                        if str(inst.get("type") or "").upper() == "METER":
                            ref_id = inst.get("meterId")
                            if ref_id is None:
                                ref_id = inst.get("meter_id")
                            if ref_id is not None:
                                ref_str = str(ref_id).strip()
                                referenced_meters.add(ref_str)
                                try:
                                    referenced_meters.add(str(int(ref_str, 16) if ref_str.lower().startswith("0x") else int(ref_str)))
                                except ValueError:
                                    pass

            orphans = set()
            for m_id in suspect_meters:
                norm_dec = None
                try:
                    norm_dec = str(int(m_id, 16) if m_id.lower().startswith("0x") else int(m_id))
                except ValueError:
                    pass
                if m_id in referenced_meters or (norm_dec is not None and norm_dec in referenced_meters):
                    logger.debug(f"[METER-CLEANUP] Skip meter {m_id} on {dev_id}: referenced by active flow instruction")
                    continue
                orphans.add(m_id)

            for m_id in sorted(orphans):
                logger.info(f"🧹 [METER-CLEANUP] Removing verified aged orphan meter {m_id} from {dev_id}")
                del_url = f"{self.base_url}/meters/{dev_id}/{m_id}"
                del_resp = self.session.delete(del_url, timeout=3)
                del_code = getattr(del_resp, "status_code", None)
                if del_code is not None and del_code not in (200, 202, 204):
                    logger.warning(f"[METER-CLEANUP] Delete meter {m_id} on {dev_id} returned HTTP {del_code}")

        except Exception as e:
            logger.warning(f"[METER-CLEANUP] Failed closed on {dev_id}: {e}")

    def get_available_switch_id(self, force_refresh: bool = False) -> Optional[str]:
        """Return first available ONOS switch DPID, refreshing cache on demand if empty."""
        for d_id, d_info in (self.switch_to_dpid_cache or {}).items():
            if isinstance(d_info, dict) and d_info.get("available"):
                return d_id
        try:
            self._refresh_device_cache(force=True)
        except Exception as exc:
            logger.debug(f"[ONOS-CACHE] On-demand refresh failed: {exc}")
        for d_id, d_info in (self.switch_to_dpid_cache or {}).items():
            if isinstance(d_info, dict) and d_info.get("available"):
                return d_id
        return None

    def get_flow_sync_state(
        self,
        dev_id: str,
        ip: str,
        cookie: int = 0,
        priority: int = 0,
        action_name: str = "",
        mac: Optional[str] = None,
    ) -> str:
        """Return authoritative ONOS flow sync state for a host/policy:
        One of: ADDED, PENDING_ADD, PENDING_REMOVE, REMOVED, FAILED, STALE_RESTRICTIVE, UNKNOWN.

        Matches ETH_SRC/ETH_DST MAC addresses (case-insensitive) AND IPv4 criteria,
        and validates treatment action semantics rather than blindly trusting priority alone.
        For OBSERVE/NORMAL/ALLOW/MONITOR, returns STALE_RESTRICTIVE if any priority>=22000
        meter/drop/quarantine flow still matches the host.
        """
        if not self.use_onos_api:
            return "ADDED"
        if not dev_id:
            return "UNKNOWN"

        norm_mac = (mac or "").strip().lower()
        norm_ip = (ip or "").strip().lower()
        act_u = (action_name or "").strip().upper()
        try:
            url = f"{self.base_url}/flows/{dev_id}"
            resp = self.session.get(url, timeout=3.0)
            if resp.status_code != 200:
                return "UNKNOWN"

            flows = resp.json().get("flows", [])
            # For OBSERVE / NORMAL / ALLOW / MONITOR:
            # 1) Verify no stale restrictive flow (>=22000) remains for this host.
            # 2) Verify default NORMAL forwarding exists on the switch.
            if act_u in ("OBSERVE", "NORMAL", "ALLOW", "MONITOR"):
                if norm_mac or norm_ip:
                    for flow in flows:
                        if int(flow.get("priority") or 0) < 22000:
                            continue
                        st_r = str(flow.get("state") or "").upper()
                        if st_r in ("REMOVED", "FAILED"):
                            continue
                        crit_r = flow.get("selector", {}).get("criteria", []) or []
                        hit = any(
                            (norm_mac and str(c.get("type") or "").upper() in ("ETH_SRC", "ETH_DST") and str(c.get("mac") or "").strip().lower() == norm_mac)
                            or (norm_ip and str(c.get("type") or "").upper() in ("IPV4_SRC", "IPV4_DST") and (str(c.get("ip") or "").strip().lower() == norm_ip or str(c.get("ip") or "").strip().lower().startswith(norm_ip + "/")))
                            for c in crit_r
                        )
                        if hit:
                            return "STALE_RESTRICTIVE"
                for flow in flows:
                    if str(flow.get("state") or "").upper() != "ADDED":
                        continue
                    instrs = flow.get("treatment", {}).get("instructions", []) or []
                    if any(i.get("type") == "OUTPUT" and str(i.get("port")).upper() == "NORMAL" for i in instrs):
                        crit = flow.get("selector", {}).get("criteria", []) or []
                        if not crit or int(flow.get("priority") or 0) <= 1000:
                            return "ADDED"
                return "REMOVED"

            matched_states = set()
            for flow in flows:
                fl_pri = int(flow.get("priority") or 0)
                if priority and fl_pri != int(priority):
                    # Allow security-app flows in [20000, 45000] when action semantics match
                    if fl_pri < 20000:
                        continue

                criteria = flow.get("selector", {}).get("criteria", []) or []
                target_match = False
                for c in criteria:
                    ctype = str(c.get("type") or "").upper()
                    cmac = str(c.get("mac") or "").strip().lower()
                    cip = str(c.get("ip") or "").strip().lower()
                    if norm_mac and ctype in ("ETH_SRC", "ETH_DST") and cmac == norm_mac:
                        target_match = True
                        break
                    if norm_ip and ctype in ("IPV4_SRC", "IPV4_DST") and (norm_ip == cip or cip.startswith(norm_ip + "/")):
                        target_match = True
                        break
                if not target_match:
                    continue

                instrs = flow.get("treatment", {}).get("instructions", []) or []
                has_meter = any(i.get("type") == "METER" for i in instrs)
                has_output = any(i.get("type") == "OUTPUT" for i in instrs)
                has_ctrl = any(i.get("type") == "OUTPUT" and str(i.get("port")).upper() == "CONTROLLER" for i in instrs)
                action_ok = True
                if act_u == "RATE_LIMIT":
                    action_ok = has_meter
                elif act_u in ("DROP", "BLOCK", "BLOCKED"):
                    action_ok = not has_output
                elif act_u in ("ISOLATE", "QUARANTINE"):
                    action_ok = (has_ctrl or not has_output)
                if not action_ok:
                    continue

                st = str(flow.get("state") or "UNKNOWN").upper()
                matched_states.add(st)

            for candidate in ("ADDED", "PENDING_ADD", "PENDING_REMOVE", "FAILED"):
                if candidate in matched_states:
                    return candidate
            if "REMOVED" in matched_states or not matched_states:
                return "REMOVED"
            return "UNKNOWN"
        except Exception as e:
            logger.debug(f"OVS sync state check failed for {ip or mac}: {e}")
            return "UNKNOWN"

    def _verify_ovs_sync(self, dev_id: str, ip: str, cookie: int, priority: int, action_name: str, mac: Optional[str] = None) -> bool:
        """Return True strictly when authoritative ONOS flow state is ADDED and action matches."""
        return self.get_flow_sync_state(
            dev_id, ip, cookie=cookie, priority=priority, action_name=action_name, mac=mac
        ) == "ADDED"

    def push_component_config(self, component: str, prop: str, value: str) -> bool:
        """Pushes a configuration property to an ONOS Component via REST API."""
        try:
            payload = {prop: value}
            resp = self.request("POST", f"/configuration/{component}", json=payload)
            if resp.status_code in (200, 201, 204):
                logger.info(f"✅ [ONOS-CONFIG] Successfully pushed {prop}={value} to {component}")
                return True
            else:
                logger.error(f"❌ [ONOS-CONFIG] Failed to push config: HTTP {resp.status_code} - {resp.text}")
                return False
        except Exception as e:
            logger.error(f"❌ [ONOS-CONFIG] Error pushing config: {e}")
            return False

    def _get_config_value(self, key: str, default):
        import os
        import json
        try:
            if os.path.exists("config.json"):
                with open("config.json", "r") as f:
                    loaded = json.load(f)
                    return loaded.get(key, default)
        except Exception:
            pass
        return default

    def test_connection(self, force: bool = False) -> bool:
        """
        Hardened SDN Verification (Phase 4).
        Validates ONOS reachability and credentials. Supports cache TTL.
        """
        now = time.time()
        ttl = float(self._get_config_value("onos_conn_cache_ttl", 5.0))
        if self._cached_connection_status is not None:
            if not force and (now - self._last_connection_test_time < ttl):
                return self._cached_connection_status
            elif force and (now - self._last_connection_test_time < 3.0):
                return self._cached_connection_status

        try:
            resp = self.request("GET", "/devices", timeout=5)
            if resp.status_code == 200:
                logger.info("✅ [ONOS-CLIENT] SDN Controller Authenticated & Reachable")
                self._cached_connection_status = True
                self.use_onos_api = True
                self._last_connection_test_time = now
                return True
            elif resp.status_code == 401:
                logger.error("❌ [ONOS-CLIENT] Authentication Failed (401). Check onos_username/password.")
            else:
                logger.error(f"❌ [ONOS-CLIENT] Unexpected status from ONOS: {resp.status_code}")
            self._cached_connection_status = False
            self.use_onos_api = False
            self._last_connection_test_time = now
            return False
        except Exception as e:
            logger.error(f"❌ [ONOS-CLIENT] Connectivity Error: {str(e)}")
            # Do not overwrite with False immediately if it was True, allowing grace period/cache reuse under transient errors
            self._cached_connection_status = False
            self.use_onos_api = False
            self._last_connection_test_time = now
            return False

    def get_status(self) -> Dict:
        """Return enforcement status for dashboard (Issue 5/7)."""
        is_connected = self._cached_connection_status if self._cached_connection_status is not None else False
        return {
            "enabled": self.enabled,
            "connected": is_connected,
            "mode": "openflow" if is_connected else "local",
            "active_policies": len(self.active_policies),
            "backend": "ONOS_REST_API_V1",
            "controller_url": self.base_url
        }

    def _validate_enforcement_safety(self, ip: str, mac: str, action: str) -> bool:
        """
        Validate safety conditions before allowing flow installation:
        1. An active entry for the block/isolation exists in enforcement_journal.json.
        2. A valid incident exists in the alerts or flows table of sdnsentinel.db or trust score < 80.
        3. The action is explicitly approved by policy (trust threshold or manual override).
        """
        import os
        import sqlite3
        
        mac_raw = mac
        mac_normalized = normalize_mac_canonical(mac)
        ip_clean = (ip or "").strip()
        logger.warning(f"🔍 [ENFORCE-TRACE-SAFETY] mac_raw='{mac_raw}' mac_normalized='{mac_normalized}' ip_clean='{ip_clean}' action={action}")
        
        if not mac_normalized and not ip_clean:
            decision = "REJECTED (Both MAC and IP are empty)"
            logger.info(f"[SAFETY-CHECK] mac_raw={mac_raw} mac_normalized={mac_normalized} journal_match=False sql_match=False alert_match=0 decision={decision}")
            return False

        # 1. Check enforcement_journal.json for an active entry
        journal_path = "/home/mahanth-s/sdnproject/enforcement_journal.json"
        has_journal_entry = False
        journal_entries = []
        if os.path.exists(journal_path):
            try:
                with open(journal_path, "r") as f:
                    journal_entries = json.load(f)
            except Exception as e:
                logger.error(f"❌ [SAFETY-GUARD] Failed to load journal: {e}")

        active_actions = {}
        for entry in journal_entries:
            e_mac = normalize_mac_canonical(entry.get("mac"))
            e_ip = (entry.get("ip") or "").strip()
            e_action = (entry.get("action") or "").lower().strip()
            e_status = (entry.get("status") or "").lower().strip()
            
            if e_action in ("block", "isolate", "quarantine") and e_status in ("pending", "success"):
                if e_mac:
                    active_actions[e_mac] = e_action
                if e_ip:
                    active_actions[e_ip] = e_action
            elif e_action in ("unblock", "allow", "reset") and e_status == "success":
                if e_mac in active_actions:
                    del active_actions[e_mac]
                if e_ip in active_actions:
                    del active_actions[e_ip]

        if (mac_normalized and mac_normalized in active_actions) or ip_clean in active_actions:
            has_journal_entry = True

        journal_match = has_journal_entry

        # 2. Check for valid incident in sdnsentinel.db or trust score < 80
        db_path = "/home/mahanth-s/sdnproject/sdnsentinel.db"
        has_incident = False
        sql_match = False
        alert_cnt = 0
        flow_cnt = 0
        trust_score = None
        manual_override = False
        db_status = ""
        db_enforce = ""
        db_manual = ""
        
        try:
            if os.path.exists(db_path):
                conn = sqlite3.connect(db_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                if mac_normalized:
                    cursor.execute("SELECT trust_score, manual_action, lifecycle_state, enforcement_state FROM endpoints WHERE mac=?", (mac_normalized,))
                else:
                    cursor.execute("SELECT trust_score, manual_action, lifecycle_state, enforcement_state FROM endpoints WHERE ip=?", (ip_clean,))
                host_row = cursor.fetchone()
                if host_row:
                    sql_match = True
                    trust_score = host_row["trust_score"]
                    manual_override = host_row["manual_action"] is not None
                    db_status = (host_row["lifecycle_state"] or "").lower().strip()
                    db_enforce = (host_row["enforcement_state"] or "").lower().strip()
                    db_manual = (host_row["manual_action"] or "").lower().strip()
                    
                    if db_status in ("blocked", "isolate", "quarantine", "rate_limit", "degraded") or \
                       db_enforce in ("blocked", "isolate", "quarantine", "rate_limit", "degraded") or \
                       db_manual in ("blocked", "isolate", "quarantine", "rate_limit", "degraded"):
                        has_journal_entry = True
                
                if mac_normalized:
                    cursor.execute("SELECT COUNT(*) as cnt FROM alerts WHERE mac=?", (mac_normalized,))
                else:
                    cursor.execute("SELECT mac FROM endpoints WHERE ip=?", (ip_clean,))
                    resolved_mac_row = cursor.fetchone()
                    if resolved_mac_row:
                        cursor.execute("SELECT COUNT(*) as cnt FROM alerts WHERE mac=?", (resolved_mac_row["mac"],))
                    else:
                        cursor.execute("SELECT COUNT(*) as cnt FROM alerts WHERE mac IS NULL")
                alert_cnt = cursor.fetchone()["cnt"]
                
                if mac_normalized:
                    cursor.execute("SELECT COUNT(*) as cnt FROM flows WHERE src_mac=?", (mac_normalized,))
                else:
                    cursor.execute("SELECT COUNT(*) as cnt FROM flows WHERE prediction_label='anomaly'")
                flow_cnt = cursor.fetchone()["cnt"]
                
                conn.close()
                
                if alert_cnt > 0 or flow_cnt > 0 or (trust_score is not None and trust_score < 80) or manual_override or \
                   db_status in ("blocked", "isolate", "quarantine", "rate_limit", "degraded") or \
                   db_enforce in ("blocked", "isolate", "quarantine", "rate_limit", "degraded") or \
                   db_manual in ("blocked", "isolate", "quarantine", "rate_limit", "degraded"):
                    has_incident = True
        except Exception as e:
            logger.error(f"❌ [SAFETY-GUARD] Database lookup failed: {e}")
            has_incident = True

        journal_match = has_journal_entry

        if not has_journal_entry:
            decision = f"REJECTED (No active journal entry for MAC={mac_normalized} IP={ip_clean})"
            logger.info(f"[SAFETY-CHECK] mac_raw={mac_raw} mac_normalized={mac_normalized} journal_match={journal_match} sql_match={sql_match} alert_match={alert_cnt} decision={decision}")
            return False

        if not has_incident:
            decision = f"REJECTED (No incident/low trust for MAC={mac_normalized} IP={ip_clean})"
            logger.info(f"[SAFETY-CHECK] mac_raw={mac_raw} mac_normalized={mac_normalized} journal_match={journal_match} sql_match={sql_match} alert_match={alert_cnt} decision={decision}")
            return False

        # 3. Explicitly approved by policy
        approved = manual_override or (trust_score is not None and trust_score < 80) or \
                   db_status in ("blocked", "isolate", "quarantine", "rate_limit", "degraded") or \
                   db_enforce in ("blocked", "isolate", "quarantine", "rate_limit", "degraded") or \
                   db_manual in ("blocked", "isolate", "quarantine", "rate_limit", "degraded")
        if not approved:
            decision = f"REJECTED (Action not approved: Trust={trust_score}, ManualOverride={manual_override})"
            logger.info(f"[SAFETY-CHECK] mac_raw={mac_raw} mac_normalized={mac_normalized} journal_match={journal_match} sql_match={sql_match} alert_match={alert_cnt} decision={decision}")
            return False

        decision = f"APPROVED (Trust={trust_score}, ManualOverride={manual_override})"
        logger.info(f"[SAFETY-CHECK] mac_raw={mac_raw} mac_normalized={mac_normalized} journal_match={journal_match} sql_match={sql_match} alert_match={alert_cnt} decision={decision}")
        return True

    # =========================================================================
    # Phase 1: Custom ONOS Security Application Dispatch
    # All write enforcement operations go through the custom app:
    #   POST /onos/sdnsentinel/command/manual
    # Read-only operations (get_devices, get_hosts, etc.) remain on /onos/v1.
    # =========================================================================

    def _java_string_hashcode(self, s: str) -> int:
        h = 0
        for c in s:
            h = (31 * h + ord(c)) & 0xFFFFFFFF
        return h if h < 0x80000000 else h - 0x100000000

    def _java_objects_hash(self, *args) -> int:
        result = 1
        for element in args:
            element_hash = 0 if element is None else self._java_string_hashcode(str(element))
            result = (31 * result + element_hash) & 0xFFFFFFFF
            result = result if result < 0x80000000 else result - 0x100000000
        return result

    def _compute_command_checksum(self, cmd_id: str, idempotency_key: str, operator: str, reason: str) -> str:
        h = self._java_objects_hash(cmd_id, idempotency_key, operator, reason)
        return hex(h & 0xFFFFFFFF)[2:]

    def _dispatch_to_security_app(self, mac: str, ip: str, action: str,
                                   rate_kbps: int = 0, reason: str = "Dashboard enforcement",
                                   operator: Optional[str] = None, trust_score: float = None,
                                   is_manual: bool = False, operator_role: Optional[str] = None,
                                   ticket: Optional[str] = None) -> dict:
        """Dispatches an enforcement command to the custom ONOS Security Application.

        This method builds a ManualEnforcementCommand payload and POSTs it to
        /onos/sdnsentinel/command/manual. This is the canonical enforcement path:

            Dashboard -> Python Backend -> Custom ONOS Security App
                -> Coordinator -> Executor -> OpenFlow -> OVS -> Network

        Returns a dict with 'success', 'statusCode', 'commandId', 'executionId', 'status', 'message'.
        """
        import uuid

        if is_protected_identity(ip, mac):
            return {
                "success": False,
                "statusCode": 403,
                "errorCode": "ERR_PROTECTED_ASSET",
                "status": "FORBIDDEN",
                "message": f"Protected infrastructure asset ({ip or mac}) is immune from enforcement actions",
                "tx_id": None,
                "latency_ms": 0,
            }

        action_lower = str(action or "").lower().replace(" ", "_")

        if is_manual:
            eff_op = (operator or "").strip()
            eff_role = (operator_role or "").strip().upper()
            eff_ticket = (ticket or "").strip()
            valid_roles = ("OPERATOR", "NETWORK_ENGINEER", "SECURITY_ADMIN", "SYSTEM")
            if (
                not eff_op
                or eff_op.upper() == "ANONYMOUS"
                or eff_role not in valid_roles
                or not eff_ticket
                or eff_ticket.upper().startswith("AUTO-")
            ):
                return {
                    "success": False,
                    "statusCode": 403,
                    "errorCode": "ERR_AUTHORIZATION",
                    "status": "FORBIDDEN",
                    "message": "Authenticated operator, valid operatorRole, and explicit non-auto ticket are required",
                    "tx_id": None,
                    "latency_ms": 0,
                }
            if action_lower in ("rate_limit", "throttle", "custom_throttle") and rate_kbps not in VALID_MANUAL_THROTTLE_RATES:
                return {
                    "success": False,
                    "statusCode": 400,
                    "errorCode": "ERR_INVALID_RATE",
                    "status": "REJECTED",
                    "message": f"Manual throttle rate must be one of {VALID_MANUAL_THROTTLE_RATES} kbps (got {rate_kbps})",
                    "tx_id": None,
                    "latency_ms": 0,
                }
        else:
            eff_op = (operator or "sentinel-trust-engine").strip()
            eff_role = (operator_role or "SYSTEM").strip().upper()
            eff_ticket = (ticket or f"SYS-ML-{uuid.uuid4().hex[:8].upper()}").strip()

        cmd_id = f"CMD-{uuid.uuid4().hex[:12].upper()}"
        idemp_key = f"IDEMP-{cmd_id}"
        tx_id = f"TX-{uuid.uuid4().hex[:8].upper()}"

        # Map action names to ActionProfile enum values expected by the Security App
        action_profile_map = {
            "block": "HARD_BLOCK",
            "blocked": "HARD_BLOCK",
            "drop": "HARD_BLOCK",
            "isolate": "QUARANTINE",
            "quarantine": "QUARANTINE",
            "rate_limit": "RATE_LIMIT_MEDIUM",
            "throttle": "RATE_LIMIT_MEDIUM",
            "custom_throttle": "RATE_LIMIT_MEDIUM",
            "monitor": "OBSERVATION",
            "observe": "OBSERVATION",
            "initializing": "OBSERVATION",
            "unknown": "OBSERVATION",
            "normal": "ALLOW_NORMAL",
            "allow": "ALLOW_NORMAL",
            "restore": "ALLOW_NORMAL",
            "unblock": "ALLOW_NORMAL",
            "trust": "ALLOW_NORMAL",
        }

        meter_profile_map = {
            "block": "NONE",
            "blocked": "NONE",
            "drop": "NONE",
            "isolate": "NONE",
            "quarantine": "NONE",
            "rate_limit": "MEDIUM",
            "throttle": "MEDIUM",
            "custom_throttle": "MEDIUM",
            "monitor": "NONE",
            "observe": "NONE",
            "initializing": "NONE",
            "unknown": "NONE",
            "normal": "NONE",
            "allow": "NONE",
            "restore": "NONE",
            "unblock": "NONE",
            "trust": "NONE",
        }

        action_profile = action_profile_map.get(action_lower, "RATE_LIMIT_MEDIUM")
        meter_profile = meter_profile_map.get(action_lower, "NONE")

        if action_lower in ("rate_limit", "throttle", "custom_throttle"):
            effective_rate = rate_kbps
            if not is_manual and effective_rate <= 0 and trust_score is not None:
                if trust_score >= 70:
                    effective_rate = 5000
                elif trust_score >= 60:
                    effective_rate = 1000
                else:
                    effective_rate = 512
            if effective_rate >= 5000:
                action_profile = "RATE_LIMIT_HIGH"
                meter_profile = "HIGH"
            elif effective_rate >= 1000:
                action_profile = "RATE_LIMIT_MEDIUM"
                meter_profile = "MEDIUM"
            elif effective_rate > 0:
                action_profile = "RATE_LIMIT_LOW"
                meter_profile = "LOW"
            else:
                action_profile = "RATE_LIMIT_MEDIUM"
                meter_profile = "MEDIUM"

        # Only explicit manual BLOCK and ISOLATE are hard administrative overrides.
        # Manual ALLOW, release, RATE_LIMIT, custom_throttle, and autonomous enforcement must NOT lock policy evaluation.
        is_hard_manual_override = bool(
            is_manual and action_lower in ("block", "blocked", "drop", "isolate", "isolated", "quarantine")
        )
        is_release_action = bool(
            is_manual and (
                action_lower in ("restore", "unblock", "release", "reset")
                or (action_lower == "normal" and (trust_score is None or float(trust_score) <= 0.0))
            )
        )
        if is_hard_manual_override:
            policy_id = f"POLICY_MANUAL_{action_lower.upper()}"
        elif is_release_action:
            policy_id = f"POLICY_MANUAL_RELEASE-{tx_id}"
        elif is_manual:
            policy_id = f"POLICY_ADVISORY_{action_lower.upper()}-{tx_id}"
        else:
            policy_id = f"POLICY-{action_lower.upper()}-{tx_id}"

        # Build the command payload matching ManualCommandRequestDto
        payload = {
            "commandId": cmd_id,
            "idempotencyKey": idemp_key,
            "operator": eff_op,
            "ticket": eff_ticket,
            "operatorRole": eff_role,
            "reason": reason,
            "hostMac": normalize_mac_canonical(mac) if mac else None,
            "policyId": policy_id,
            "actionProfile": action_profile,
            "meterProfile": meter_profile,
            "manualOverride": is_hard_manual_override,
            "commandChecksum": self._compute_command_checksum(cmd_id, idemp_key, eff_op, reason)
        }

        if rate_kbps > 0:
            payload["rateKbps"] = rate_kbps
        if trust_score is not None and not is_release_action:
            payload["trustScore"] = float(trust_score)

        bridge_headers: Dict[str, str] = {}
        bridge_secret = (os.environ.get("SENTINEL_ONOS_BRIDGE_SECRET") or os.environ.get("SENTINEL_AUTH_SECRET") or "").strip()
        if bridge_secret:
            tok_payload = json.dumps(
                {"sub": eff_op, "role": eff_role, "exp": int(time.time()) + 300},
                separators=(",", ":"),
            ).encode("utf-8")
            tok_b64 = base64.urlsafe_b64encode(tok_payload).decode("ascii")
            sig_b64 = base64.urlsafe_b64encode(
                hmac.new(bridge_secret.encode("utf-8"), tok_b64.encode("ascii"), hashlib.sha256).digest()
            ).decode("ascii")
            bridge_headers["X-Sentinel-Operator-Token"] = f"{tok_b64}.{sig_b64}"
        sys_api_key = (os.environ.get("SENTINEL_SYSTEM_API_KEY") or "").strip()
        if sys_api_key:
            bridge_headers["X-API-Key"] = sys_api_key

        url = f"/onos/sdnsentinel/command/manual"
        logger.info(f"🛡️ [SECURITY-APP-DISPATCH] Sending enforcement command to custom ONOS app: "
                     f"action={action} mac={mac} ip={ip} cmd_id={cmd_id} tx_id={tx_id}")

        try:
            t_start = time.time()
            req_kwargs = {"json": payload, "timeout": 10}
            if bridge_headers:
                req_kwargs["headers"] = bridge_headers
            resp = self.request("POST", url, **req_kwargs)
            latency_ms = (time.time() - t_start) * 1000.0

            if resp.status_code in (200, 202):
                result = resp.json()
                res_status = str(result.get("status", "ACCEPTED")).upper()
                terminal_failures = {"FAILED", "REJECTED", "TIMEOUT", "CANCELLED", "NOT_FOUND", "ERROR"}
                is_terminal_failure = res_status in terminal_failures
                is_indeterminate = res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE")
                # R10-H6a: NEVER mask terminal failure or indeterminate statuses as ACCEPTED_PENDING.
                is_async_pending = (
                    (not is_terminal_failure)
                    and (not is_indeterminate)
                    and ((resp.status_code == 202) or res_status in ("DISPATCHED", "ACCEPTED", "ACCEPTED_PENDING", "PENDING"))
                )
                if is_terminal_failure or is_indeterminate:
                    public_status = res_status
                elif is_async_pending:
                    public_status = "ACCEPTED_PENDING"
                else:
                    public_status = res_status
                dispatch_ok = (not is_indeterminate) and (not is_terminal_failure)
                logger.info(f"{'❌' if is_terminal_failure else '⚠️' if is_indeterminate else '⏳' if is_async_pending else '✅'} [SECURITY-APP-RESPONSE] "
                            f"http={resp.status_code} status={public_status} executionId={result.get('executionId')} "
                            f"latency={latency_ms:.1f}ms")
                return {
                    "success": dispatch_ok,
                    "accepted_pending": is_async_pending,
                    "verified": False,
                    "cleanup_pending": is_indeterminate,
                    "outcome_indeterminate": is_indeterminate,
                    "statusCode": resp.status_code,
                    "commandId": result.get("commandId", cmd_id),
                    "executionId": result.get("executionId", tx_id),
                    "status": public_status,
                    "message": result.get("message", "Command accepted" if dispatch_ok else f"Command {public_status}"),
                    "resolvedPolicyId": result.get("resolvedPolicyId"),
                    "resolvedState": result.get("resolvedState"),
                    "resolvedRateKbps": result.get("resolvedRateKbps"),
                    "resolvedTrustScore": result.get("resolvedTrustScore"),
                    "tx_id": tx_id,
                    "latency_ms": latency_ms,
                }
            else:
                result = {}
                try:
                    result = resp.json()
                except Exception:
                    pass
                res_status = str(result.get("status", "REJECTED")).upper()
                is_indeterminate = res_status in ("CLEANUP_PENDING", "OUTCOME_INDETERMINATE")
                logger.error(f"{'⚠️' if is_indeterminate else '❌'} [SECURITY-APP-REJECTED] "
                            f"status_code={resp.status_code} status={res_status} "
                            f"message={result.get('message', resp.text[:200])}")
                return {
                    "success": False,
                    "cleanup_pending": is_indeterminate,
                    "outcome_indeterminate": is_indeterminate,
                    "statusCode": resp.status_code,
                    "errorCode": result.get("errorCode"),
                    "commandId": cmd_id,
                    "executionId": tx_id,
                    "status": res_status,
                    "message": result.get("message", f"HTTP {resp.status_code}"),
                    "tx_id": tx_id,
                    "latency_ms": latency_ms,
                }
        except Exception as e:
            logger.error(f"❌ [SECURITY-APP-ERROR] Failed to dispatch to custom ONOS app: {e}")
            return {
                "success": False,
                "statusCode": 502,
                "errorCode": "ERR_ONOS_UNREACHABLE",
                "commandId": cmd_id,
                "executionId": tx_id,
                "status": "ERROR",
                "message": str(e),
                "tx_id": tx_id,
                "latency_ms": 0,
            }

    def get_transaction_status(self, execution_id: str, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
        """Single-shot non-blocking read of ONOS Security App transaction status (never defaults unknown states to ACTIVE)."""
        if not execution_id or not str(execution_id).strip():
            return None
        from urllib.parse import quote
        active_states = {
            "NEW", "POLICY_ASSIGNED", "PLAN_COMPILED", "VALIDATED", "QUEUED",
            "PENDING", "PENDING_INSTALL", "INSTALLING", "WAITING_FOR_METERS",
            "INSTALLED", "VERIFYING", "RETRY_PENDING", "RETRYING",
            "ROLLBACK_PENDING", "ROLLING_BACK", "ACCEPTED_PENDING",
            "IN_PROGRESS", "RUNNING", "ACTIVE",
        }
        terminal_non_verified_states = {
            "FAILED_TIMEOUT", "CANCELLED", "SKIPPED_ALREADY_EXECUTED", "RECOVERED",
        }
        safe_id = quote(str(execution_id).strip(), safe="")
        url = f"/onos/sdnsentinel/command/status/{safe_id}"
        try:
            resp = self.request("GET", url, timeout=timeout)
            if resp.status_code == 200:
                data = resp.json()
                if not isinstance(data, dict):
                    return None
                state = data.get("state")
                state_u = str(state or "").strip().upper()
                is_verified = bool(data.get("isVerified", False))
                is_failed = bool(data.get("isFailed", False))
                if is_verified:
                    status = "SUCCESS"
                elif is_failed:
                    status = "FAILED"
                elif state_u in terminal_non_verified_states:
                    status = state_u
                elif state_u in active_states:
                    status = "ACTIVE"
                else:
                    status = "UNKNOWN"
                return {
                    "status": status,
                    "state": state,
                    "isVerified": is_verified,
                    "isFailed": is_failed,
                    "data": data,
                }
            if resp.status_code == 404:
                return {"status": "NOT_FOUND", "state": None, "isVerified": False, "isFailed": False}
        except Exception as e:
            logger.debug(f"Single-shot status lookup failed for {execution_id}: {e}")
        return None

    def wait_for_transaction(self, execution_id: str, timeout: int = 15) -> dict:
        """Polls the ONOS Security App for the final status of a transaction."""
        start_time = time.time()
        url = f"/onos/sdnsentinel/command/status/{execution_id}"
        
        while time.time() - start_time < timeout:
            try:
                resp = self.request("GET", url, timeout=3)
                if resp.status_code == 200:
                    data = resp.json()
                    state = data.get("state")
                    is_verified = data.get("isVerified", False)
                    is_failed = data.get("isFailed", False)
                    
                    if is_verified:
                        return {"status": "SUCCESS", "state": state, "data": data}
                    elif is_failed:
                        return {"status": "FAILED", "state": state, "data": data}
                    
                    # Transaction is still PENDING_INSTALL, WAITING_FOR_METERS, etc.
                elif resp.status_code == 404:
                    return {"status": "NOT_FOUND"}
            except Exception as e:
                logger.warning(f"Error polling transaction {execution_id}: {e}")
            
            time.sleep(1.0)
            
        return {"status": "TIMEOUT"}

    def enforce_policy(self, state: str, src_ip: str, mac: str = None, trust_score: float = None,
                       is_permanent: bool = False, is_manual: bool = False, rate_kbps: int = 0,
                       operator: Optional[str] = None, operator_role: Optional[str] = None,
                       ticket: Optional[str] = None, reason: Optional[str] = None) -> bool:
        """
        Main entry point for state-driven enforcement (Phase 6 / Phase 1 Migration).

        ARCHITECTURE: All write operations are dispatched through the custom ONOS
        Security Application. The canonical path is:

            Dashboard -> Python Backend -> Custom ONOS Security App
                -> Coordinator -> Executor -> OpenFlow -> OVS -> Network

        Legacy direct flow manipulation is retained ONLY as a fallback when the
        custom app is unreachable (circuit breaker OPEN or connection failure).
        """
        logger.warning(f"🔍 [ENFORCE-TRACE-5] ENTERED enforce_policy: state={state} src_ip={src_ip} mac={mac} "
                       f"trust={trust_score} permanent={is_permanent} manual={is_manual} enabled={self.enabled} "
                       f"use_onos_api={self.use_onos_api}")
        t_start = time.time()
        self.last_dispatch_result = {}
        if not self.enabled:
            logger.warning(f"🔍 [ENFORCE-TRACE-5a] EARLY RETURN: enabled={self.enabled}")
            return False

        # SAFETY GATE: Central Enforcement Chokepoint
        try:
            with open("/home/mahanth-s/sdnproject/config.json", "r") as f:
                cfg = json.load(f)
                autonomous_blocking = cfg.get("autonomous_blocking", True)
        except Exception as e:
            logger.error(f"Failed to read config for safety gate: {e}. Defaulting to safe Observation-Only mode.")
            autonomous_blocking = False

        state_norm = str(state or "").strip().lower()
        lock = getattr(self, "_state_lock", None)
        if lock is not None:
            with lock:
                existing_policy = dict(self.active_policies.get(src_ip, {}))
        else:
            existing_policy = dict(self.active_policies.get(src_ip, {}))
        if existing_policy.get("manual_override"):
            if not is_manual:
                logger.info(f"🛡️ [ONOS-CLIENT] Suppressing autonomous '{state}' for {src_ip}: hard manual override active.")
                return False
            if state_norm in ("rate_limit", "throttle", "custom_throttle"):
                logger.info(f"🛡️ [ONOS-CLIENT] Suppressing non-release '{state}' for {src_ip}: hard manual override active.")
                return False

        if not autonomous_blocking and not is_manual:
            logger.warning(f"🛡️ [SAFETY-GATE] OBSERVATION ONLY: Proposed enforcement '{state}' for {src_ip} skipped because autonomous_blocking=false.")
            return "OBSERVATION_ONLY"

        if not is_manual and trust_score is None and state_norm in (
            "normal", "allow", "restore", "unblock", "trust", "observe", "monitor", "initializing", "unknown"
        ):
            logger.warning(f"🛡️ [SAFETY-GATE] OBSERVATION ONLY: Autonomous '{state}' for {src_ip} skipped because authoritative trust_score is unknown (None).")
            return "OBSERVATION_ONLY"


        # Defensive guard: automatic enforcement requires a resolved IP identity.
        # MAC-only is insufficient for behavioral verification.
        if not src_ip or not isinstance(src_ip, str) or src_ip in ("Unknown", "None", ""):
            logger.warning(f"🛡️ [ENFORCE-GUARD] Rejected enforcement for unresolved identity: "
                           f"src_ip={src_ip} mac={mac}. Behavioral verification requires a resolved IP.")
            return False

        if not mac and not src_ip:
            logger.warning(f"🔍 [ENFORCE-TRACE-5a] EARLY RETURN: no identity provided src_ip='{src_ip}' mac='{mac}'")
            return False

        if is_protected_identity(src_ip, mac):
            logger.warning(f"🛡️ [SAFETY-BLOCK] Rejected enforcement for PROTECTED gateway/infrastructure identity: ip={src_ip} mac={mac}")
            self.last_dispatch_result = {
                "success": False,
                "statusCode": 403,
                "errorCode": "ERR_PROTECTED_ASSET",
                "status": "FORBIDDEN",
                "message": f"Protected infrastructure asset ({src_ip or mac}) is immune from enforcement actions",
            }
            return False

        t_score = trust_score
        t_label = f"{t_score:.1f}" if isinstance(t_score, (int, float)) else "unknown"
        logger.info(f"💾 [ENFORCEMENT-DECISION] device={mac or 'Unknown'} trust_score={t_label} policy={state} action={state} reason=StateDrivenEnforcement")
        logger.info(f"📝 [TX-BEGIN] Enforcement: {src_ip} -> {state} (Permanent={is_permanent})")

        # ── Phase 1: Try Custom ONOS Security App First ──
        if is_manual and state_norm in ("rate_limit", "throttle", "custom_throttle"):
            if rate_kbps not in VALID_MANUAL_THROTTLE_RATES:
                self.last_dispatch_result = {
                    "success": False,
                    "statusCode": 400,
                    "errorCode": "ERR_INVALID_RATE",
                    "status": "REJECTED",
                    "message": f"Manual throttle rate must be one of {VALID_MANUAL_THROTTLE_RATES} kbps (got {rate_kbps})",
                }
                logger.warning(f"🛑 [MANUAL-RATE-INVALID] {self.last_dispatch_result['message']}")
                return False
        elif not is_manual and rate_kbps <= 0 and state_norm in ("rate_limit", "throttle", "custom_throttle"):
            if trust_score is not None:
                if trust_score < 60:
                    rate_kbps = 512
                elif trust_score < 70:
                    rate_kbps = 1000
                elif trust_score < 80:
                    rate_kbps = 5000
                else:
                    rate_kbps = 5000
            else:
                rate_kbps = 1000

        app_result = self._dispatch_to_security_app(
            mac=mac, ip=src_ip, action=state,
            rate_kbps=rate_kbps,
            reason=reason or f"StateDrivenEnforcement: {state} (trust={t_label})",
            operator=operator,
            trust_score=t_score,
            is_manual=is_manual,
            operator_role=operator_role,
            ticket=ticket,
        )
        if lock is not None:
            with lock:
                self.last_dispatch_result = app_result
        else:
            self.last_dispatch_result = app_result

        if app_result["success"]:
            total_ms = (time.time() - t_start) * 1000.0
            resolved_state = str(app_result.get("resolvedState") or "").upper()
            resolved_rate = app_result.get("resolvedRateKbps")
            tracked_state = state.upper()
            tracked_rate = rate_kbps if state_norm in ("rate_limit", "throttle", "custom_throttle") else 0
            if resolved_state in ("BLOCKED",):
                tracked_state = "BLOCKED"
                tracked_rate = 0
            elif resolved_state in ("ISOLATED", "ISOLATE"):
                tracked_state = "ISOLATE"
                tracked_rate = 0
            elif resolved_state in ("RATE_LIMITED", "RATE_LIMIT", "THROTTLED"):
                tracked_state = "RATE_LIMIT"
                if resolved_rate:
                    tracked_rate = int(resolved_rate)
            elif resolved_state in ("TRUSTED", "NORMAL", "MONITORED"):
                tracked_state = "NORMAL"
                tracked_rate = 0

            # R09-06 / R10-M4: HTTP 202 / DISPATCHED is ACCEPTED_PENDING only — track per-IP under lock,
            # recording submitted_at so permanent (expires_at == 0) policies keep working in-flight checks.
            now_sub = time.time()
            pending_rec = {
                "ip": src_ip,
                "state": tracked_state,
                "rate_kbps": tracked_rate,
                "manual_override": bool(is_manual and state_norm in ("block", "blocked", "drop", "isolate", "isolated", "quarantine")),
                "submitted_at": now_sub,
                "expires_at": 0 if is_permanent else (now_sub + 60),
                "tx_id": app_result.get("tx_id"),
                "execution_id": app_result.get("executionId"),
            }
            if lock is not None:
                with lock:
                    if not hasattr(self, "pending_policies_by_ip"):
                        self.pending_policies_by_ip = {}
                    if not hasattr(self, "_dispatch_seq_by_ip"):
                        self._dispatch_seq_by_ip = {}
                    if not hasattr(self, "_exec_seq_by_ip_id"):
                        self._exec_seq_by_ip_id = {}
                    next_seq = int(self._dispatch_seq_by_ip.get(src_ip, 0)) + 1
                    self._dispatch_seq_by_ip[src_ip] = next_seq
                    pending_rec["commit_seq"] = next_seq
                    if pending_rec["execution_id"]:
                        self._exec_seq_by_ip_id[(src_ip, str(pending_rec["execution_id"]))] = next_seq
                    if pending_rec["tx_id"]:
                        self._exec_seq_by_ip_id[(src_ip, str(pending_rec["tx_id"]))] = next_seq
                    while len(self._exec_seq_by_ip_id) > 2048:
                        self._exec_seq_by_ip_id.pop(next(iter(self._exec_seq_by_ip_id)))
                    self.pending_policies_by_ip[src_ip] = pending_rec
                    self.last_pending_policy = dict(pending_rec)
            else:
                if not hasattr(self, "pending_policies_by_ip"):
                    self.pending_policies_by_ip = {}
                if not hasattr(self, "_dispatch_seq_by_ip"):
                    self._dispatch_seq_by_ip = {}
                if not hasattr(self, "_exec_seq_by_ip_id"):
                    self._exec_seq_by_ip_id = {}
                next_seq = int(self._dispatch_seq_by_ip.get(src_ip, 0)) + 1
                self._dispatch_seq_by_ip[src_ip] = next_seq
                pending_rec["commit_seq"] = next_seq
                if pending_rec["execution_id"]:
                    self._exec_seq_by_ip_id[(src_ip, str(pending_rec["execution_id"]))] = next_seq
                if pending_rec["tx_id"]:
                    self._exec_seq_by_ip_id[(src_ip, str(pending_rec["tx_id"]))] = next_seq
                while len(self._exec_seq_by_ip_id) > 2048:
                    self._exec_seq_by_ip_id.pop(next(iter(self._exec_seq_by_ip_id)))
                self.pending_policies_by_ip[src_ip] = pending_rec
                self.last_pending_policy = dict(pending_rec)
            logger.info(f"⏳ [TX-ACCEPTED-PENDING] Target: {mac or src_ip} | Action: {state} (resolved={tracked_state}) | "
                       f"Dispatch Latency: {total_ms:.1f}ms | Status: ACCEPTED_PENDING (awaiting verification) | "
                       f"TX: {app_result.get('tx_id', 'N/A')}")
            return app_result.get("executionId") or app_result.get("tx_id") or True

        # V4 Requirement 2: Disable ONOS Legacy Fallback
        # If the custom app fails (e.g. 404, 500, rejected), we MUST fail the enforcement.
        logger.error(f"❌ [ENFORCE-FAILED] Custom ONOS app dispatch failed ({app_result.get('message', 'unknown')}). "
                     f"Legacy fallback is strictly disabled in V4. Enforcement failed for {src_ip}.")
        
        total_ms = (time.time() - t_start) * 1000.0
        logger.error(f"📊 [ENFORCEMENT-KPI] Target: {mac or src_ip} | Action: {state} | Total Latency: {total_ms:.1f}ms | Status: FAILED (No Fallback)")
        return False

    def get_pending_policy(self, src_ip: str) -> Optional[Dict]:
        """R10-M4: Thread-safe lookup of per-IP pending policy metadata."""
        if not src_ip:
            return None
        lock = getattr(self, "_state_lock", None)
        if lock is not None:
            with lock:
                rec = getattr(self, "pending_policies_by_ip", {}).get(src_ip)
                return dict(rec) if isinstance(rec, dict) else None
        rec = getattr(self, "pending_policies_by_ip", {}).get(src_ip)
        return dict(rec) if isinstance(rec, dict) else None

    def commit_active_policy(
        self,
        src_ip: str,
        tracked_state: str,
        rate_kbps: int = 0,
        manual_override: bool = False,
        is_permanent: bool = False,
        tx_id: Optional[str] = None,
        execution_id: Optional[str] = None,
        commit_seq: Optional[int] = None,
    ) -> bool:
        """R09-06 / R10-H7 / R10-M4 / PG-02 (R09.2-L5): Commit flat active_policies entry under lock AFTER verification succeeds.

        Enforces monotonic per-IP commit ordering when ``commit_seq`` is supplied (rejecting stale out-of-order
        commits) and only clears ``pending_policies_by_ip[src_ip]`` when no newer pending execution exists.
        """
        def _apply_commit() -> bool:
            if not hasattr(self, "_committed_seq_by_ip"):
                self._committed_seq_by_ip = {}
            current_seq = int(self._committed_seq_by_ip.get(src_ip, 0))
            exec_seq_map = getattr(self, "_exec_seq_by_ip_id", {})
            resolved_seq = commit_seq
            if resolved_seq is None:
                if execution_id is not None and (src_ip, str(execution_id)) in exec_seq_map:
                    resolved_seq = exec_seq_map[(src_ip, str(execution_id))]
                elif tx_id is not None and (src_ip, str(tx_id)) in exec_seq_map:
                    resolved_seq = exec_seq_map[(src_ip, str(tx_id))]
            if resolved_seq is not None:
                eff_seq = int(resolved_seq)
                existing_entry = self.active_policies.get(src_ip)
                existing_exec = existing_entry.get("execution_id") if isinstance(existing_entry, dict) else None
                if eff_seq < current_seq or (
                    eff_seq == current_seq
                    and execution_id is not None
                    and existing_exec is not None
                    and str(existing_exec) != str(execution_id)
                ):
                    logger.info(
                        f"⏭️ [TX-STALE-COMMIT-IGNORED] {src_ip} skipped stale commit seq={eff_seq} current={current_seq} (exec={execution_id}, existing_exec={existing_exec})"
                    )
                    return False
            else:
                eff_seq = current_seq + 1
            now_v = time.time()
            new_entry = {
                "state": tracked_state.upper(),
                "rate_kbps": int(rate_kbps or 0),
                "manual_override": bool(manual_override),
                "verified_at": now_v,
                "expires_at": 0 if is_permanent else (now_v + 60),
                "tx_id": tx_id,
                "execution_id": execution_id,
                "commit_seq": eff_seq,
            }
            self.active_policies[src_ip] = new_entry
            self._committed_seq_by_ip[src_ip] = eff_seq
            if hasattr(self, "pending_policies_by_ip"):
                pend = self.pending_policies_by_ip.get(src_ip)
                if isinstance(pend, dict):
                    pend_exec = pend.get("execution_id")
                    pend_seq = pend.get("commit_seq")
                    should_pop = (
                        (execution_id is None and commit_seq is None)
                        or (execution_id is not None and pend_exec == execution_id)
                        or (isinstance(pend_seq, int) and pend_seq <= eff_seq)
                    )
                    if should_pop:
                        self.pending_policies_by_ip.pop(src_ip, None)
            return True

        lock = getattr(self, "_state_lock", None)
        if lock is not None:
            with lock:
                committed = _apply_commit()
        else:
            committed = _apply_commit()
        if committed:
            logger.info(f"✅ [TX-VERIFIED-COMMIT] {src_ip} active policy committed ({tracked_state.upper()}, rate={rate_kbps}kbps, exec={execution_id})")
        return committed

    def revert_active_policy(self, src_ip: str, prev_policy: Optional[Dict] = None) -> None:
        """Restore tracked ONOS active_policies cache entry when verification or rollback fails."""
        if not src_ip:
            return
        lock = getattr(self, "_state_lock", None)
        if lock is not None:
            with lock:
                if prev_policy is not None:
                    restored = dict(prev_policy)
                    restored.pop("prev_policy", None)
                    self.active_policies[src_ip] = restored
                else:
                    self.active_policies.pop(src_ip, None)
                if hasattr(self, "pending_policies_by_ip"):
                    self.pending_policies_by_ip.pop(src_ip, None)
        else:
            if prev_policy is not None:
                restored = dict(prev_policy)
                restored.pop("prev_policy", None)
                self.active_policies[src_ip] = restored
            else:
                self.active_policies.pop(src_ip, None)
            if hasattr(self, "pending_policies_by_ip"):
                self.pending_policies_by_ip.pop(src_ip, None)

    def is_sdn_ready(self) -> bool:
        """Gating: Skip enforcement until ONOS discovers hosts and devices (Phase 7.1)."""
        try:
            h_resp = self.request("GET", "/hosts", timeout=2)
            d_resp = self.request("GET", "/devices", timeout=2)
            if h_resp.status_code == 200 and d_resp.status_code == 200:
                hosts = h_resp.json().get("hosts", [])
                devices = d_resp.json().get("devices", [])
                ready = len(hosts) > 0 and len(devices) > 0
                if not ready:
                    logger.warning(f"🕒 [SDN-GATING] Waiting for discovery: Hosts={len(hosts)}, Devices={len(devices)}")
                return ready
            return False
        except: return False

    def _resolve_switch_name(self, dev_id: str) -> str:
        """Dynamically maps an ONOS Device ID (of:...) to an OVS bridge name."""
        try:
            target_dpid = dev_id.split(":")[-1].lower()
            target_dpid_clean = target_dpid.lstrip('0')
            if not target_dpid_clean:
                target_dpid_clean = '0'
                
            if hasattr(self, "_bridge_mappings") and self._bridge_mappings:
                if target_dpid in self._bridge_mappings:
                    return self._bridge_mappings[target_dpid]

            bridges = subprocess.check_output(["sudo", "ovs-vsctl", "list-br"], text=True).strip().split('\n')
            self._bridge_mappings = {}
            for br in bridges:
                br = br.strip()
                if not br: continue
                try:
                    dpid = subprocess.check_output(["sudo", "ovs-vsctl", "get", "bridge", br, "datapath_id"], text=True).strip().strip('"').lower()
                    self._bridge_mappings[dpid] = br
                    dpid_clean = dpid.lstrip('0')
                    if not dpid_clean: dpid_clean = '0'
                    self._bridge_mappings[dpid_clean] = br
                except Exception as ex:
                    logger.debug(f"[OVS-RESOLVE] Failed to get datapath_id for bridge {br}: {ex}")

            if target_dpid in self._bridge_mappings:
                return self._bridge_mappings[target_dpid]
            if target_dpid_clean in self._bridge_mappings:
                return self._bridge_mappings[target_dpid_clean]
        except Exception as e:
            logger.warning(f"⚠️ [OVS-RESOLVE-FAILED] Failed to resolve switch name for {dev_id}: {e}")

        # Fallback to Mininet naming convention if lookup fails
        return "s1" if "0000000001" in dev_id else ("s2" if "0000000002" in dev_id else "s3")

    def get_devices(self) -> List[Dict]:
        """Get all SDN switches/devices from ONOS."""
        try:
            resp = self.request("GET", "/devices", timeout=5)
            if resp.status_code == 200:
                return resp.json().get("devices", [])
            return []
        except Exception as e:
            logger.error(f"❌ [ONOS-DEVICES] Query failed: {e}")
            return []

    def get_hosts(self) -> List[Dict]:
        """Get all hosts discovered by ONOS hostprovider."""
        try:
            resp = self.request("GET", "/hosts", timeout=5)
            if resp.status_code == 200:
                return resp.json().get("hosts", [])
            return []
        except Exception as e:
            logger.error(f"❌ [ONOS-HOSTS] Query failed: {e}")
            return []

    def get_links(self) -> List[Dict]:
        """Get all infrastructure links from ONOS."""
        try:
            resp = self.request("GET", "/links", timeout=5)
            if resp.status_code == 200:
                return resp.json().get("links", [])
            return []
        except Exception as e:
            logger.error(f"❌ [ONOS-LINKS] Query failed: {e}")
            return []

    def get_port_stats(self, device_id: str) -> List[Dict]:
        """Get port statistics for a specific switch."""
        try:
            resp = self.request("GET", f"/statistics/ports/{device_id}", timeout=5)
            if resp.status_code == 200:
                return resp.json().get("statistics", [])
            return []
        except Exception as e:
            logger.error(f"❌ [ONOS-PORT-STATS] Query failed for {device_id}: {e}")
            return []

    def get_flows_for_device(self, device_id: str) -> List[Dict]:
        """Get all flow rules for a specific switch."""
        try:
            resp = self.request("GET", f"/flows/{device_id}", timeout=5)
            if resp.status_code == 200:
                return resp.json().get("flows", [])
            return []
        except Exception as e:
            logger.error(f"❌ [ONOS-FLOWS] Query failed for {device_id}: {e}")
            return []

    def get_all_flows(self) -> List[Dict]:
        """Get all flow rules across all switches."""
        try:
            resp = self.request("GET", "/flows", timeout=10)
            if resp.status_code == 200:
                return resp.json().get("flows", [])
            return []
        except Exception as e:
            logger.error(f"❌ [ONOS-FLOWS] Query all flows failed: {e}")
            return []

    def compute_app_cookie(self, mac: str) -> int:
        SENTINEL_COOKIE_NAMESPACE = 0x4700000000000000
        if not mac:
            return SENTINEL_COOKIE_NAMESPACE
        h = 0
        for c in mac.upper().strip():
            h = (31 * h + ord(c)) & 0xFFFFFFFF
        if h >= 0x80000000:
            h -= 0x100000000
        hash_val = h & 0x0000FFFFFFFFFFFF
        return SENTINEL_COOKIE_NAMESPACE | hash_val

    def generate_canonical_selector(self, criteria: List[Dict]) -> str:
        parts = []
        for c in criteria:
            if c['type'] == 'ETH_SRC':
                parts.append(f"ETH_SRC:{c['mac']}")
            elif c['type'] == 'ETH_TYPE':
                parts.append(f"ETH_TYPE:{str(c.get('ethType', '')).lower()}")
            elif c['type'] == 'IP_PROTO':
                parts.append(f"IP_PROTO:{c.get('protocol')}")
            elif c['type'] == 'UDP_SRC':
                parts.append(f"UDP_SRC:{c.get('udpPort')}")
            elif c['type'] == 'UDP_DST':
                parts.append(f"UDP_DST:{c.get('udpPort')}")
        return ",".join(sorted(parts))

    def generate_canonical_treatment(self, instructions: List[Dict]) -> str:
        parts = []
        for inst in instructions:
            if inst['type'] == 'OUTPUT':
                parts.append(f"OUTPUT:{inst['port']}")
            elif inst['type'] == 'METER':
                parts.append("METER")
            elif inst['type'] == 'NOACTION':
                parts.append("DROP")
        if not parts:
            parts.append("DROP")
        return ",".join(sorted(parts))

    def hash_flow(self, priority: int, cookie: int, selector: str, treatment: str) -> str:
        import hashlib
        fingerprint = f"priority={priority}|cookie=0x{cookie:x}|selector={selector}|treatment={treatment}"
        return hashlib.sha256(fingerprint.encode('utf-8')).hexdigest()

    def generate_execution_plan(self, mac: str, expected_state: str) -> set:
        """Returns a set of expected SHA-256 hashes for the given state (INV-16)."""
        mac = mac.upper()
        cookie = self.compute_app_cookie(mac)
        hashes = set()
        
        def add_rule(prio, sel, treat):
            hashes.add(self.hash_flow(prio, cookie, sel, treat))
            
        if expected_state == "ISOLATE":
            add_rule(40010, f"ETH_SRC:{mac},ETH_TYPE:0x806", "OUTPUT:NORMAL")
            add_rule(40010, f"ETH_SRC:{mac},ETH_TYPE:0x800,IP_PROTO:17,UDP_DST:67,UDP_SRC:68", "OUTPUT:NORMAL")
            add_rule(40010, f"ETH_SRC:{mac},ETH_TYPE:0x800,IP_PROTO:17,UDP_DST:53", "OUTPUT:NORMAL")
            add_rule(40000, f"ETH_SRC:{mac}", "DROP")
        elif expected_state == "BLOCK":
            add_rule(50000, f"ETH_SRC:{mac}", "DROP")
        elif expected_state == "RATE_LIMIT":
            add_rule(22000, f"ETH_SRC:{mac}", "METER,OUTPUT:NORMAL")
            
        return hashes

    def verify_execution_plan(self, mac: str, device_id: str, expected_state: str) -> bool:
        """INV-15/INV-16: Fetch actual flows, normalize, and compare SHA256 hashes."""
        if expected_state not in ["ISOLATE", "BLOCK", "RATE_LIMIT", "NORMAL"]:
            return True
            
        expected_hashes = self.generate_execution_plan(mac, expected_state)
        
        if expected_state == "NORMAL":
            expected_hashes = set()
            
        actual_flows = self.get_flows_for_device(device_id)
        
        cookie = self.compute_app_cookie(mac)
        actual_hashes = set()
        
        for f in actual_flows:
            f_cookie = f.get('cookie', 0)
            if f_cookie != cookie:
                continue
                
            sel = self.generate_canonical_selector(f.get('selector', {}).get('criteria', []))
            treat = self.generate_canonical_treatment(f.get('treatment', {}).get('instructions', []))
            actual_hashes.add(self.hash_flow(f.get('priority', 0), f_cookie, sel, treat))
            
        if expected_hashes == actual_hashes:
            logger.info(f"✅ [INV-16] Execution Plan verified for {mac} (State={expected_state})")
            return True
        else:
            logger.error(f"❌ [INV-16] Verification failed for {mac}. Expected: {expected_hashes}, Actual: {actual_hashes}")
            return False

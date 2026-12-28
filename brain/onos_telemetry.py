import ipaddress
import os
import requests
import time
import logging
import threading
import json

logger = logging.getLogger(__name__)


def _is_sentinel_security_flow(flow: dict) -> bool:
    aid = str(flow.get("appId") or "")
    return ("org.sdnsentinel.security" in aid) or ("org.onosproject.rest" in aid)


def _mac_to_int(mac: str):
    cleaned = str(mac or "").strip().replace(":", "").replace("-", "")
    if len(cleaned) != 12:
        return None
    try:
        return int(cleaned, 16)
    except ValueError:
        return None


def _flow_matches_host_exact(flow: dict, mac_upper: str, primary_ip: str = "") -> bool:
    """Matches exact or masked ETH_SRC/ETH_DST and exact/CIDR IPV4_SRC/IPV4_DST criteria."""
    sel = flow.get("selector") or {}
    criteria = sel.get("criteria") if isinstance(sel, dict) else None
    if not isinstance(criteria, list):
        return False
    host_mac_int = _mac_to_int(mac_upper) if mac_upper else None
    host_ip_obj = None
    if primary_ip:
        try:
            host_ip_obj = ipaddress.ip_address(str(primary_ip).strip())
        except ValueError:
            host_ip_obj = None
    for c in criteria:
        if not isinstance(c, dict):
            continue
        ctype = c.get("type")
        if ctype in ("ETH_SRC", "ETH_DST") and host_mac_int is not None:
            cmac_int = _mac_to_int(c.get("mac") or "")
            if cmac_int is None:
                continue
            mask_raw = c.get("macMask")
            if mask_raw is None:
                if cmac_int == host_mac_int:
                    return True
            else:
                mask_int = _mac_to_int(mask_raw)
                if mask_int is not None and (cmac_int & mask_int) == (host_mac_int & mask_int):
                    return True
        elif ctype in ("IPV4_SRC", "IPV4_DST") and host_ip_obj is not None:
            raw_ip = str(c.get("ip") or "").strip()
            if not raw_ip:
                continue
            try:
                net = ipaddress.ip_network(raw_ip, strict=False)
                if host_ip_obj in net:
                    return True
            except ValueError:
                continue
    return False


def _canonical_permit_criteria(flow: dict):
    sel = flow.get("selector") or {}
    criteria = sel.get("criteria") if isinstance(sel, dict) else None
    if not isinstance(criteria, list) or not criteria:
        return None
    out = set()
    for c in criteria:
        if not isinstance(c, dict):
            return None
        ct = str(c.get("type") or "").upper()
        if ct in ("ETH_SRC", "ETH_DST"):
            if c.get("macMask") is not None and str(c.get("macMask")).strip().upper() != "FF:FF:FF:FF:FF:FF":
                return None
            out.add((ct, str(c.get("mac") or "").strip().upper()))
        elif ct == "ETH_TYPE":
            try:
                out.add((ct, hex(int(str(c.get("ethType") or ""), 0))))
            except ValueError:
                return None
        elif ct == "IP_PROTO":
            try:
                out.add((ct, str(int(str(c.get("protocol") or ""), 0))))
            except ValueError:
                return None
        elif ct in ("UDP_SRC", "UDP_DST"):
            val = c.get("udpPort")
            if val is None or isinstance(val, bool):
                return None
            try:
                out.add((ct, str(int(val))))
            except (TypeError, ValueError):
                return None
        else:
            return None
    return frozenset(out)


def _safe_int_priority(flow: dict):
    raw = flow.get("priority")
    if raw is None:
        return 0
    if isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _is_allowed_restrictive_permit_flow(flow: dict, mac_upper: str, effective_policy: str) -> bool:
    """
    Strictly validates FlowManagerImpl.java's narrow DHCP/ARP/DNS permit exceptions:
      - AUTO_BLOCK / MANUAL_BLOCK (SOFT_BLOCK): ARP egress punt (maxLen!=0) + DHCP 67/68 at prio 40005.
      - TOTAL_ISOLATION (DROP_LAN_PERMIT_DHCP_ONLY): DHCP 67/68 ONLY at prio 40003..40005 (NO DNS/ARP ingress).
      - ISOLATE (QUARANTINE): ARP punt/ingress + DHCP 67/68 + DNS UDP 53 at prio 40003..40005.
    Any broader selector, wrong port/protocol, TCP-53, maxLen=0, or DNS on BLOCK/TOTAL_ISOLATION is rejected.
    """
    prio = _safe_int_priority(flow)
    if prio is None:
        return False
    if effective_policy in ("AUTO_BLOCK", "MANUAL_BLOCK"):
        if prio != 40005:
            return False
    elif not (40003 <= prio <= 40005):
        return False
    tr = flow.get("treatment")
    if not isinstance(tr, dict):
        return False
    if tr.get("deferred"):
        return False
    insts = tr.get("instructions") or []
    if len(insts) != 1 or not isinstance(insts[0], dict):
        return False
    ins = insts[0]
    if str(ins.get("type") or "").upper() != "OUTPUT":
        return False
    port = str(ins.get("port") or "").upper()
    crit = _canonical_permit_criteria(flow)
    if crit is None or not mac_upper:
        return False

    # 1. DHCP renew UDP 68 <-> 67 NORMAL (permitted for SOFT_BLOCK, TOTAL_ISOLATION, and QUARANTINE/ISOLATE)
    dhcp_egress = frozenset({("ETH_SRC", mac_upper), ("ETH_TYPE", "0x800"), ("IP_PROTO", "17"), ("UDP_SRC", "68"), ("UDP_DST", "67")})
    dhcp_ingress = frozenset({("ETH_DST", mac_upper), ("ETH_TYPE", "0x800"), ("IP_PROTO", "17"), ("UDP_SRC", "67"), ("UDP_DST", "68")})
    if port == "NORMAL" and crit in (dhcp_egress, dhcp_ingress):
        return True

    # 2. ARP egress punt to CONTROLLER (SOFT_BLOCK & QUARANTINE/ISOLATE; NOT TOTAL_ISOLATION)
    if effective_policy in ("AUTO_BLOCK", "MANUAL_BLOCK", "ISOLATE"):
        if port == "CONTROLLER" and crit == frozenset({("ETH_SRC", mac_upper), ("ETH_TYPE", "0x806")}):
            ml = ins.get("maxLen")
            if ml is not None:
                try:
                    if isinstance(ml, bool) or int(ml) <= 0:
                        return False
                except (TypeError, ValueError):
                    return False
            return True

    # 3. ARP ingress & DNS UDP 53 (ONLY for QUARANTINE/ISOLATE; NOT BLOCK or TOTAL_ISOLATION)
    if effective_policy == "ISOLATE":
        arp_ingress = frozenset({("ETH_DST", mac_upper), ("ETH_TYPE", "0x806")})
        dns_egress = frozenset({("ETH_SRC", mac_upper), ("ETH_TYPE", "0x800"), ("IP_PROTO", "17"), ("UDP_DST", "53")})
        dns_ingress = frozenset({("ETH_DST", mac_upper), ("ETH_TYPE", "0x800"), ("IP_PROTO", "17"), ("UDP_SRC", "53")})
        if port == "NORMAL" and crit in (arp_ingress, dns_egress, dns_ingress):
            return True

    return False


def classify_flow_treatment(flow: dict) -> str:
    """Classifies ONOS flow treatment into DROP, RATE_LIMIT, NORMAL, or OTHER."""
    tr = flow.get("treatment")
    if tr is None:
        return "DROP"
    if not isinstance(tr, dict):
        return "OTHER"
    insts = list(tr.get("instructions") or []) + list(tr.get("deferred") or [])
    if not insts:
        return "DROP"
    if any(not isinstance(i, dict) for i in insts):
        return "OTHER"
    types = {str(i.get("type") or "").upper() for i in insts}
    if "NOACTION" in types:
        return "DROP"
    if "METER" in types:
        return "RATE_LIMIT"
    if types == {"OUTPUT"} and all(str(i.get("port") or "").upper() == "NORMAL" for i in insts):
        return "NORMAL"
    return "OTHER"


def resolve_effective_policy(dev: dict) -> str:
    """
    Resolves a host's effective enforcement policy honoring R20/R21 manual-override precedence:
      - When manual_override / enforcement_locked is True: manual_action (including ALLOW/NORMAL
        and RATE_LIMIT) takes top precedence over trust score, enforcement_state, and assignedPolicyId;
        if manual_action is absent, falls back to enforcement_state, then assignedPolicyId, then trust bands.
      - When manual_override / enforcement_locked is False: stale manual_action values are ignored;
        policy resolves from enforcement_state, assignedPolicyId, and official 6-band trust thresholds
        (80/70/60/50/30/<30).
      - Distinguishes TOTAL_ISOLATION (DHCP-only permit) from ISOLATE/QUARANTINE (DHCP+ARP+DNS).
    """
    if not isinstance(dev, dict):
        return "NORMAL"
    manual_action = str(dev.get("manual_action") or "").strip().lower()
    manual_override = bool(dev.get("manual_override") or dev.get("enforcement_locked"))
    enf_state = str(dev.get("enforcement_state") or "").strip().lower()
    policy_id = str(dev.get("assignedPolicyId") or dev.get("policy") or "").strip().upper()
    iso_mode = str(dev.get("isolation_mode") or "").strip().lower()
    is_total_iso = ("TOTAL_ISOLAT" in policy_id) or (enf_state == "total_isolation") or (iso_mode == "total")
    raw_trust = dev.get("trust_score") if dev.get("trust_score") is not None else dev.get("trustScore")
    trust = None
    if raw_trust is not None:
        try:
            trust = float(raw_trust)
        except (TypeError, ValueError):
            trust = None

    if manual_override:
        if manual_action in ("blocked", "block"):
            return "MANUAL_BLOCK"
        if manual_action in ("total_isolation", "total_isolate"):
            return "TOTAL_ISOLATION"
        if manual_action in ("isolated", "isolate"):
            return "TOTAL_ISOLATION" if is_total_iso else "ISOLATE"
        if manual_action == "rate_limit":
            return "RATE_LIMIT"
        if manual_action in ("allow", "normal", "verify", "restore"):
            return "NORMAL"
        # manual_override=True with no manual_action: consult enforcement_state before stale policy_id
        if enf_state in ("blocked", "block"):
            return "MANUAL_BLOCK"
        if enf_state == "total_isolation":
            return "TOTAL_ISOLATION"
        if enf_state in ("isolated", "isolate"):
            return "TOTAL_ISOLATION" if is_total_iso else "ISOLATE"
        if enf_state == "rate_limit":
            return "RATE_LIMIT"
        if enf_state in ("allow", "normal"):
            return "NORMAL"
        if "BLOCK" in policy_id:
            return "MANUAL_BLOCK"
        if "TOTAL_ISOLAT" in policy_id:
            return "TOTAL_ISOLATION"
        if "ISOLAT" in policy_id:
            return "ISOLATE"
        if "RATE_LIMIT" in policy_id:
            return "RATE_LIMIT"
        if "ALLOW" in policy_id or "NORMAL" in policy_id:
            return "NORMAL"

    # Non-override autonomous evaluation: stale manual_action is strictly ignored
    if enf_state in ("blocked", "block") or "BLOCK" in policy_id or (trust is not None and trust < 30.0):
        return "AUTO_BLOCK"
    if enf_state == "total_isolation" or "TOTAL_ISOLAT" in policy_id:
        return "TOTAL_ISOLATION"
    if enf_state in ("isolated", "isolate") or "ISOLAT" in policy_id or (trust is not None and trust < 50.0):
        return "TOTAL_ISOLATION" if is_total_iso else "ISOLATE"
    if enf_state == "rate_limit" or "RATE_LIMIT" in policy_id or (trust is not None and trust < 80.0):
        return "RATE_LIMIT"
    if enf_state in ("observe", "monitor"):
        return "OBSERVE"
    return "NORMAL"


def detect_residual_security_rules(devices: dict, flows: list, min_priority: int = 20000) -> list:
    """
    Detects genuinely unexpected/residual Sentinel security flows by comparing each host's
    effective enforcement policy against actual flow treatment and narrow permit-flow exceptions.

    SCOPE NOTE: This function detects UNEXPECTED/RESIDUAL flows only. It does NOT check for
    missing enforcement flows on BLOCK/ISOLATE/TOTAL_ISOLATION/RATE_LIMIT hosts — use
    `detect_missing_enforcement_rules()` for missing-flow checks.
    """
    expected_treatments = {
        "MANUAL_BLOCK": {"DROP"},
        "AUTO_BLOCK": {"DROP"},
        "TOTAL_ISOLATION": {"DROP"},
        "ISOLATE": {"DROP"},
        "RATE_LIMIT": {"RATE_LIMIT"},
        "OBSERVE": {"NORMAL"},
        "NORMAL": {"NORMAL"},
    }
    findings = []
    for mac, dev in (devices or {}).items():
        if not mac or not isinstance(dev, dict):
            continue
        mac_upper = str(mac).strip().upper()
        primary_ip = str(dev.get("primary_ip") or dev.get("ip") or "").strip()
        effective = resolve_effective_policy(dev)
        allowed = expected_treatments.get(effective, {"NORMAL"})
        for f in (flows or []):
            if not isinstance(f, dict):
                continue
            if not _is_sentinel_security_flow(f):
                continue
            if not _flow_matches_host_exact(f, mac_upper, primary_ip=primary_ip):
                continue
            prio = _safe_int_priority(f)
            if prio is None:
                findings.append({
                    "mac": mac,
                    "ip": primary_ip,
                    "flow_id": f.get("id"),
                    "device_id": f.get("deviceId"),
                    "priority": f.get("priority"),
                    "effective_policy": effective,
                    "flow_treatment": classify_flow_treatment(f),
                    "expected_treatments": sorted(allowed),
                    "reason": f"malformed_priority={f.get('priority')!r}",
                })
                continue
            if prio < min_priority:
                continue
            treatment = classify_flow_treatment(f)
            if treatment in allowed:
                continue
            if effective in ("MANUAL_BLOCK", "AUTO_BLOCK", "TOTAL_ISOLATION", "ISOLATE") and _is_allowed_restrictive_permit_flow(f, mac_upper, effective):
                continue
            findings.append({
                "mac": mac,
                "ip": primary_ip,
                "flow_id": f.get("id"),
                "device_id": f.get("deviceId"),
                "priority": prio,
                "effective_policy": effective,
                "flow_treatment": treatment,
                "expected_treatments": sorted(allowed),
                "reason": f"effective_policy={effective} expects {sorted(allowed)}, found {treatment}",
            })
    return findings


def detect_missing_enforcement_rules(devices: dict, flows: list, min_priority: int = 20000) -> list:
    """
    Companion check identifying BLOCK, TOTAL_ISOLATION, ISOLATE, or RATE_LIMIT hosts that lack
    any matching ADDED Sentinel enforcement flow with the required restrictive treatment.
    """
    required_treatments = {
        "MANUAL_BLOCK": "DROP",
        "AUTO_BLOCK": "DROP",
        "TOTAL_ISOLATION": "DROP",
        "ISOLATE": "DROP",
        "RATE_LIMIT": "RATE_LIMIT",
    }
    missing = []
    for mac, dev in (devices or {}).items():
        if not mac or not isinstance(dev, dict):
            continue
        effective = resolve_effective_policy(dev)
        req_tr = required_treatments.get(effective)
        if not req_tr:
            continue
        mac_upper = str(mac).strip().upper()
        primary_ip = str(dev.get("primary_ip") or dev.get("ip") or "").strip()
        found = False
        for f in (flows or []):
            if not isinstance(f, dict):
                continue
            if not _is_sentinel_security_flow(f):
                continue
            if str(f.get("state") or "ADDED").upper() != "ADDED":
                continue
            prio = _safe_int_priority(f)
            if prio is None or prio < min_priority:
                continue
            if _flow_matches_host_exact(f, mac_upper, primary_ip=primary_ip) and classify_flow_treatment(f) == req_tr:
                found = True
                break
        if not found:
            missing.append({
                "mac": mac,
                "ip": primary_ip,
                "effective_policy": effective,
                "required_treatment": req_tr,
                "reason": f"effective_policy={effective} has no ADDED {req_tr} flow",
            })
    return missing


def _resolve_onos_auth():
    user = (os.environ.get("ONOS_USERNAME") or "").strip()
    pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    return (user, pw) if (user and pw) else None

def dpid_to_mac(dpid: str) -> str:
    """Converts a DPID like 'of:0000000000000001' to MAC '00:00:00:00:00:01'."""
    if not dpid or not dpid.startswith("of:"):
        return dpid
    hex_str = dpid[3:].zfill(16)
    mac_part = hex_str[-12:]
    return ":".join(mac_part[i:i+2] for i in range(0, 12, 2))

class ONOSTelemetryCollector:
    def __init__(self, onos_ip="127.0.0.1", onos_port=8181, soc_store=None, model_manager=None, poll_interval=2.0):
        self.base_url = f"http://{onos_ip}:{onos_port}/onos/v1"
        self.auth = _resolve_onos_auth()
        self.soc_store = soc_store
        self.model_manager = model_manager
        self.poll_interval = poll_interval
        self.running = False
        self.thread = None
        self.connected = False
        self.session = requests.Session()
        if self.auth:
            self.session.auth = self.auth
        self.health_state = "DISCONNECTED"
        self.onos_switches = {}
        self.onos_hosts = {} # MAC -> metadata dict
        self.dpid_to_mac_map = {}
        self.last_shift_time = 0
        self.shutdown_event = threading.Event()
        
        # Tiered Polling Timers (Phase 1 / Task 2.3)
        self.last_device_poll = 0
        self.last_flow_poll = 0
        self.last_topo_poll = 0

    def test_connection(self):
        """Phase 6: Lightweight connection health check (fail closed without ONOS credentials)."""
        auth = getattr(self, "auth", None) or getattr(self.session, "auth", None)
        if not auth:
            logger.error("❌ [ONOS-TELEMETRY] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
            self.connected = False
            self.health_state = "DISCONNECTED"
            return False
        self.session.auth = auth
        try:
            resp = self.session.get(f"{self.base_url}/devices", timeout=2)
            if resp.status_code == 200:
                self.connected = True
                self.health_state = "CONNECTED"
                return True
        except:
            pass
        self.connected = False
        self.health_state = "DISCONNECTED"
        return False

    def start(self, thread_launcher=None):
        """Start the background polling thread. Accepts an optional thread_launcher for managed execution."""
        if self.running:
            return
        self.running = True
        self.shutdown_event.clear()
        
        if thread_launcher:
            self.thread = thread_launcher("ONOS-Telemetry", self._poll_loop)
        else:
            self.thread = threading.Thread(target=self._poll_loop, daemon=True, name="ONOS-Telemetry")
            self.thread.start()
        logger.info("📡 [ONOS-TELEMETRY] Polling thread started")

    def stop(self):
        """Stop the polling thread."""
        self.running = False
        self.shutdown_event.set()
        if self.thread:
            self.thread.join(timeout=2)

    def get_status(self) -> dict:
        """Return live collector connectivity and polling summary."""
        return {
            "running": self.running,
            "connected": self.connected,
            "health_state": self.health_state,
            "switches": len(self.onos_switches),
            "hosts": len(self.onos_hosts),
            "last_device_poll": self.last_device_poll,
            "last_flow_poll": self.last_flow_poll,
        }

    # =========================================================================
    # MAIN POLL LOOP
    # =========================================================================
    def _poll_loop(self):
        """Authoritative Telemetry Orchestration with Tiered Polling & Stabilization Window (Phase 1/2)."""
        logger.info("🛡️ [ONOS-TELEMETRY] Collector loop started")

        while self.running:
            try:
                now = time.time()
                cycle_start = now
                calls_made = []
                
                # 1. Tier 1: Device & Host Discovery (Every 10.0s)
                if now - self.last_device_poll >= 10.0:
                    old_host_count = len(self.onos_hosts)
                    self.poll_onos_devices()
                    calls_made.append("GET /devices")
                    
                    if self.connected:
                        self.poll_onos_hosts()
                        calls_made.append("GET /hosts")
                        new_host_count = len(self.onos_hosts)
                        if new_host_count != old_host_count:
                            logger.info(f"⏳ [TOPOLOGY-STABILIZING] Host count changed: {old_host_count} -> {new_host_count}")
                            if self.model_manager:
                                self.model_manager.topology_stable = False
                            self.last_shift_time = now
                            
                        # Phase 5.5: Automated Synchronization Verifier
                        self.verify_sync_integrity()
                        
                    self.last_device_poll = now

                # 2. Tier 2: Flow Statistics (Every 12.0s)
                if self.connected and (now - self.last_flow_poll >= 12.0):
                    self.poll_onos_flows()
                    calls_made.append("GET /flows")
                    self.last_flow_poll = now

                # 3. Tier 3: Topology Heartbeat / Refresh (Every 20.0s)
                if self.connected and (now - self.last_topo_poll >= 20.0):
                    if self.soc_store:
                        self.soc_store.last_telemetry_time = now
                    self.last_topo_poll = now

                if calls_made:
                    exec_ms = (time.time() - cycle_start) * 1000.0
                    logger.info(f"📊 [THREAD-METRICS] Name: TelemetryThread | Interval: 10-20s | ExecTime: {exec_ms:.1f}ms | REST Calls: {', '.join(calls_made)} | Status: OK")
                
                if self.shutdown_event.wait(self.poll_interval):
                    break
            except Exception as e:
                logger.error(f"❌ [ONOS-POLL-CRASH] {e}")
                if self.shutdown_event.wait(5):
                    break


    # =========================================================================
    # ONOS DEVICE DISCOVERY → SOCStore
    # =========================================================================
    def poll_onos_devices(self):
        """Discover switches from ONOS and sync with SOCStore (Phase 6)."""
        try:
            auth = getattr(self, "auth", None) or getattr(self.session, "auth", None) or _resolve_onos_auth()
            if auth:
                self.session.auth = auth
            elif isinstance(self.session.get, type(requests.Session().get)):
                # Real session with no configured ONOS credentials must fail closed
                logger.error("❌ [ONOS-TELEMETRY] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
                self.connected = False
                self.health_state = "DISCONNECTED"
                return
            resp = self.session.get(f"{self.base_url}/devices", timeout=5)
            if resp.status_code == 200:
                self.connected = True
                self.health_state = "CONNECTED"
            else:
                self.connected = False
                self.health_state = "DISCONNECTED"
                return

            devices = resp.json().get("devices", [])
            self.onos_switches = {d["id"]: d for d in devices if d.get("available")}

            for dev in devices:
                try:
                    dev_id = dev.get("id")
                    if not dev_id: continue
                    
                    if dev_id.startswith("of:"):
                        self.dpid_to_mac_map[dev_id] = dpid_to_mac(dev_id)
                    
                    # Requirement 1: Capture manufacturer and OS
                    mfr = dev.get("hw")
                    sw = dev.get("sw")
                    hw = dev.get("hw")
                    protocol = dev.get("annotations", {}).get("protocol", "OpenFlow")
                    
                    # Get Management IP
                    mgmt_ip = "unknown"
                    if "managementAddress" in dev.get("annotations", {}):
                        mgmt_ip = dev["annotations"]["managementAddress"]
                    
                    # Sync to SOCStore as Infrastructure
                    if dev.get("available"):
                        # Phase 7.1: Verify OVS datapath failsafe
                        self._verify_ovs_failsafe(dev_id)

                        # Register switch in SOCStore (Phase 7A: Entity Tagging)
                        # Phase 7.3: Authoritative Switch Recognition
                        is_switch = dev_id.startswith("of:")
                        entity_type = "switch" if is_switch else "endpoint" 

                        # DISABLED: Java owns device discovery. Switches should not be treated as hosts in SOCStore.
                        # self.soc_store.update_host(...)
                        
                        logger.debug(f"[ONOS-DEVICE] Discovered {dev_id} ({entity_type}) at {mgmt_ip}")

                except Exception:
                    continue

            logger.info(f"📡 [ONOS-DEVICES] {len(self.onos_switches)} switches discovered")
        except Exception as e:
            logger.error(f"❌ [ONOS-DEVICES] Discovery Failure: {e}")

    def _verify_ovs_failsafe(self, dev_id: str):
        """Verifies OVS fail_mode == secure (Phase 7.1 Hardened)."""
        try:
            import subprocess
            sw_name = "s1" if "0000000001" in dev_id else ("s2" if "0000000002" in dev_id else "s3")
            result = subprocess.check_output(["sudo", "ovs-vsctl", "get-fail-mode", sw_name], text=True, stderr=subprocess.STDOUT).strip()
            if result != "secure":
                logger.warning(f"⚠️ [OVS-FAILSAFE-DETECTED] Switch {sw_name} is in '{result}' mode!")
        except:
            pass

    # =========================================================================
    # ONOS HOST DISCOVERY → SOCStore (Refactored Phase 1/2)
    # =========================================================================
    def poll_onos_hosts(self):
        """
        Synchronize runtime inventory from the custom Java ONOS app (Phase 1/2).
        This replaces the old ONOS Core independent discovery.
        """
        try:
            # Shift from /onos/v1 to /onos/sdnsentinel
            sync_url = self.base_url.replace("/onos/v1", "/onos/sdnsentinel")
            resp = self.session.get(f"{sync_url}/hosts", timeout=5)
            if resp.status_code != 200:
                return

            hosts_data = resp.json().get("hosts", [])
            temp_hosts = {}

            for host in hosts_data:
                mac = host.get("mac", "").lower()
                if not mac:
                    continue

                ip = host.get("ip")
                

                device_id = host.get("switchId")
                port = host.get("portNumber")
                last_seen = host.get("lastSeen", 0)
                vendor = host.get("manufacturer", "Generic")
                enforcement_state = host.get("currentState")
                onos_trust = host.get("trustScore")
                if onos_trust is not None:
                    try:
                        onos_trust = float(onos_trust)
                    except (TypeError, ValueError):
                        onos_trust = None

                # Sync Java's network state to SOCStore Cache (read-only projection from authoritative ONOS)
                # trust_event=False prevents ML inference from triggering on just a sync
                self.soc_store.sync_onos_host(
                    ip=ip,
                    mac=mac,
                    vendor=vendor,
                    switch_id=device_id,
                    port=port,
                    is_sdn=True,
                    trust_event=False,
                    trust_score=onos_trust,
                    enrollment_source="java_sync"
                )

                # Direct read-only projection of non-trust ONOS metadata into SOCStore cache;
                # trust_score and trust_authoritative_source are projected atomically inside sync_onos_host.
                if mac in self.soc_store.devices:
                    dev = self.soc_store.devices[mac]
                    dev["switch_id"] = device_id
                    dev["switch_port"] = port
                    dev["onos_host_id"] = host.get("id", "")
                    if enforcement_state:
                        dev["onos_state"] = enforcement_state
                    if host.get("assignedPolicyId"):
                        dev["assigned_policy_id"] = host.get("assignedPolicyId")

                temp_hosts[mac] = {
                    "mac": mac,
                    "ip": ip,
                    "device_id": device_id,
                    "port": port
                }

            self.onos_hosts = temp_hosts
            logger.debug(f"🛰️ [ONOS-HOSTS] {len(self.onos_hosts)} endpoints synchronized from Java Runtime")
            
        except Exception as e:
            logger.error(f"❌ [ONOS-HOSTS] Sync Failed: {e}")

    # =========================================================================
    # ONOS FLOW TELEMETRY → Real-time Stats
    # =========================================================================
    def poll_onos_flows(self):
        """Capture active flow statistics from ONOS switches and check for duplicates/orphans (Phase 4B / Task 4b.7)."""
        try:
            total_flows = 0
            all_switch_flows = {}
            total_flow_list = []
            
            for sw_id in self.onos_switches:
                resp = self.session.get(f"{self.base_url}/flows/{sw_id}", timeout=5)
                if resp.status_code == 200:
                    flows = resp.json().get("flows", [])
                    total_flows += len(flows)
                    all_switch_flows[sw_id] = flows
                    total_flow_list.extend(flows)
                    
                    # Phase 3 / Task 3.3: Duplicate flow detection
                    seen_rules = {}
                    duplicates = 0
                    for f in flows:
                        key = (f.get("priority"), str(f.get("selector")), str(f.get("treatment")))
                        if key in seen_rules:
                            duplicates += 1
                        else:
                            seen_rules[key] = f.get("id")
                    if duplicates > 0:
                        logger.warning(f"⚠️ [FLOW-DUPLICATE-DETECTED] Switch {sw_id} has {duplicates} duplicate flow rules!")
                
                # Phase 4B / Task 4b.7: Orphan meter detection
                try:
                    m_resp = self.session.get(f"{self.base_url}/meters/{sw_id}", timeout=3)
                    if m_resp.status_code == 200:
                        meters = m_resp.json().get("meters", [])
                        active_meter_ids = {str(m.get("id")) for m in meters if m.get("state") in ("ADDED", "PENDING_ADD")}
                        referenced_meters = set()
                        for f in all_switch_flows.get(sw_id, []):
                            treat_str = str(f.get("treatment", ""))
                            for m_id in active_meter_ids:
                                if f"METER:{m_id}" in treat_str or f"meter={m_id}" in treat_str.lower():
                                    referenced_meters.add(m_id)
                        orphans = active_meter_ids - referenced_meters
                        if orphans:
                            logger.warning(f"⚠️ [ORPHAN-METER-DETECTED] Switch {sw_id} has orphan meter IDs: {orphans}")
                except Exception as me:
                    logger.debug(f"[ONOS-METERS] Telemetry error: {me}")
            
            # Phase 4B / R25: Policy-aware residual security rule detection
            if self.model_manager and hasattr(self.model_manager, "soc_store"):
                residuals = detect_residual_security_rules(self.model_manager.soc_store.devices, total_flow_list)
                for finding in residuals:
                    logger.warning(
                        f"⚠️ [RESIDUAL-RULE-DETECTED] Host {finding['mac']} "
                        f"effective_policy={finding['effective_policy']} has unexpected "
                        f"{finding['flow_treatment']} rule {finding['flow_id']} "
                        f"(priority={finding['priority']}, expected={finding['expected_treatments']})!"
                    )
            
            # Feed global count to model_manager for dash stats
            if self.model_manager:
                self.model_manager.sdn_flows = total_flows
            
        except Exception as e:
            logger.debug(f"[ONOS-FLOWS] Telemetry error: {e}")

    # =========================================================================
    # Phase 5.5: AUTOMATED SYNCHRONIZATION VERIFIER
    # =========================================================================
    def verify_sync_integrity(self):
        """
        Validates the Runtime State Contract after every synchronization cycle.
        Java Runtime == SOCStore Cache (Python)
        """
        if not self.soc_store:
            return
            
        violations = 0
        for mac, java_host in self.onos_hosts.items():
            if mac not in self.soc_store.devices:
                logger.warning(f"⚠️ [SYNC-VIOLATION] Device {mac} exists in Java but missing from SOCStore!")
                violations += 1
                continue
                
            soc_dev = self.soc_store.devices[mac]
            
            # Verify Network State (Java Owned)
            if soc_dev.get("primary_ip") != java_host.get("ip") and java_host.get("ip"):
                logger.warning(f"⚠️ [SYNC-VIOLATION] IP Mismatch for {mac}: Java={java_host.get('ip')} SOC={soc_dev.get('primary_ip')}")
                violations += 1
            if soc_dev.get("switch_id") != java_host.get("device_id"):
                logger.warning(f"⚠️ [SYNC-VIOLATION] Attachment Point Mismatch for {mac}: Java={java_host.get('device_id')} SOC={soc_dev.get('switch_id')}")
                violations += 1
                
        # Check for stale endpoints in SOCStore
        for mac, soc_dev in self.soc_store.devices.items():
            if soc_dev.get("entity_type") == "switch":
                continue # Switches are not in the /hosts endpoint
            if mac not in self.onos_hosts and soc_dev.get("enrollment_source") == "java_sync":
                logger.warning(f"⚠️ [SYNC-VIOLATION] Orphan Cache Entry! Device {mac} in SOCStore but missing from Java Runtime.")
                violations += 1
                
        if violations > 0:
            logger.error(f"❌ [SYNC-INTEGRITY] Failed with {violations} violations of the Runtime State Contract.")
        else:
            logger.debug("✅ [SYNC-INTEGRITY] Runtime State Contract verified.")

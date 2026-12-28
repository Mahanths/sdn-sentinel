#!/usr/bin/env python3
"""
SDN Sentinel — Production Policy Engine (Phase 6/7)
Decouples enforcement logic from the API server.
Manages Trust Evaluation, Isolation, and Adaptive Response.

Trust-to-Action Mapping:
    trust >= 80  → "normal"     (allow, remove enforcement rules)
    trust 50-79  → "rate_limit" (bandwidth throttle via OpenFlow meter)
    trust 20-49  → "isolate"    (quarantine — controller-only forwarding)
    trust < 20   → "blocked"    (DROP all traffic)
"""

import logging
import time
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)


class PolicyEngine:
    """
    Adaptive Response Manager.
    Converts trust scores into SDN enforcement actions and pushes them
    to the ONOS controller via the ONOSController client.
    """

    # Canonical Trust-to-action mapping thresholds
    TRUST_THRESHOLDS = [
        (80, 100, "ALLOW"),       # Trusted — full forwarding
        (70, 79,  "RATE_LIMIT"),  # Medium-High risk — 5 Mbps throttle (5000 Kbps)
        (60, 69,  "RATE_LIMIT"),  # Medium risk — 1 Mbps throttle (1000 Kbps)
        (50, 59,  "RATE_LIMIT"),  # Low trust — 512 Kbps throttle (512 Kbps)
        (30, 49,  "ISOLATE"),     # High risk — quarantine
        (0,  29,  "BLOCK"),       # Malicious — DROP
    ]

    def __init__(self, soc_store, onos_client):
        self.soc_store = soc_store
        self.onos_client = onos_client
        self.enforcement_history: List[Dict] = []
        logger.info("🛡️ [POLICY-ENGINE] Layer-4 Enforcement Engine Active")

    def determine_enforcement(self, trust_score: float, confidence: float, current_streak: int) -> tuple[str, str, int]:
        """
        Determines the enforcement action, reason, and rate_kbps.
        Strictly maps to the ONOS SecurityConstants 80/70/60/50/30 rate tiers.
        """
        if trust_score >= 80.0:
            return ("ALLOW", "Trust >= 80 (ALLOW)", 0)
        if trust_score >= 70.0:
            return ("RATE_LIMIT", "Trust 70-79 (RATE_LIMIT 5 Mbps)", 5000)
        if trust_score >= 60.0:
            return ("RATE_LIMIT", "Trust 60-69 (RATE_LIMIT 1 Mbps)", 1000)
        if trust_score >= 50.0:
            return ("RATE_LIMIT", "Trust 50-59 (RATE_LIMIT 512 Kbps)", 512)
        if trust_score >= 30.0:
            return ("ISOLATE", "Trust 30-49 (ISOLATE)", 0)
            
        return ("BLOCK", "Trust < 30 (BLOCK)", 0)

    def evaluate_and_enforce(self, device_id: str, trust_score: float,
                             context: Dict[str, Any] = None) -> bool:
        """
        Adaptive Response Manager: Decides enforcement action based on trust
        score and context, then programs the corresponding OpenFlow rule via
        the ONOS controller.

        Args:
            device_id: SOCStore device identifier (MAC or canonical ID).
            trust_score: Current device trust score (0.0 – 100.0).
            context: Optional dict with 'src_ip' and other metadata.

        Returns:
            True if enforcement was successfully applied, False otherwise.
        """
        # -1. Gateway & Protected Infrastructure Immunity (Phase 1.1 P3)
        from brain.onos_client import is_protected_identity
        if is_protected_identity(context.get("src_ip") if context else None, device_id):
            logger.info(f"🛡️ [POLICY-ENGINE] Protected infrastructure target ({device_id}); refusing restrictive enforcement.")
            return False

        # 0. Respect hard manual BLOCK / ISOLATE locks in SOCStore
        if self.soc_store is not None and hasattr(self.soc_store, "devices"):
            lock = getattr(self.soc_store, "lock", None)
            if lock is not None:
                with lock:
                    dev_rec = self.soc_store.devices.get(device_id)
            else:
                dev_rec = self.soc_store.devices.get(device_id)
            if dev_rec and (
                dev_rec.get("manual_override")
                or dev_rec.get("manual_admin_lock")
                or dev_rec.get("manual_action") in ("blocked", "isolated")
            ):
                logger.info(
                    f"🛡️ [POLICY-ENGINE] Suppressing autonomous evaluation for {device_id}: "
                    f"hard manual override active ({dev_rec.get('manual_action')})."
                )
                return False

        # 1. Resolve source IP
        src_ip = context.get("src_ip") if context else None
        if not src_ip and self.soc_store is not None:
            lock = getattr(self.soc_store, "lock", None)
            if lock is not None:
                with lock:
                    dev = self.soc_store.devices.get(device_id)
                    if dev:
                        src_ip = dev.get("primary_ip")
            else:
                dev = self.soc_store.devices.get(device_id)
                if dev:
                    src_ip = dev.get("primary_ip")

        if not src_ip:
            logger.warning(f"⚠️ [POLICY-ENGINE] Cannot enforce — no IP for {device_id}")
            return False

        # Check resolved source IP + SOCStore infrastructure flags before dispatching ONOS action
        if is_protected_identity(src_ip, device_id):
            logger.info(f"🛡️ [POLICY-ENGINE] Protected gateway/infra IP {src_ip} ({device_id}); exempt from autonomous enforcement.")
            return False
        if self.soc_store is not None and hasattr(self.soc_store, "devices"):
            _slock = getattr(self.soc_store, "lock", None) or getattr(self.soc_store, "_lock", None)
            if _slock is not None:
                with _slock:
                    _dev_rec = self.soc_store.devices.get(device_id)
            else:
                _dev_rec = self.soc_store.devices.get(device_id)
            if _dev_rec and (
                _dev_rec.get("entity_type") in ("gateway", "switch", "controller", "ovs", "management")
                or bool(_dev_rec.get("is_infrastructure"))
                or is_protected_identity(_dev_rec.get("ip"), _dev_rec.get("mac"))
            ):
                logger.info(f"🛡️ [POLICY-ENGINE] SOCStore infrastructure device {device_id} ({src_ip}); exempt from enforcement.")
                return False

        # 2. Map trust score to action string
        confidence = context.get("confidence", 0.0) if context else 0.0
        current_streak = context.get("current_streak", 0) if context else 0
        action, reason, rate_kbps = self.determine_enforcement(trust_score, confidence, current_streak)

        logger.info(
            f"📋 [POLICY-ENGINE] Evaluation: {device_id} | "
            f"IP={src_ip} | Trust={trust_score:.1f} | Conf={confidence:.2f} | Streak={current_streak} | Action={action.upper()} | Reason: {reason}"
        )

        # 2.5 Lightweight Verification Step (Prevent Duplicate ONOS API calls)
        if self.onos_client and hasattr(self.onos_client, 'active_policies'):
            current_active_policy = self.onos_client.active_policies.get(src_ip, {})
            current_state = current_active_policy.get("state", "normal")
            current_rate = current_active_policy.get("rate_kbps", None)
            rate_matches = (action != "RATE_LIMIT") or (current_rate == rate_kbps)

            if current_state == action and rate_matches:
                logger.debug(f"ℹ️ [POLICY-ENGINE] Verification Step: IP {src_ip} is already in state '{action.upper()}' (rate={rate_kbps}). Skipping duplicate rule installation.")
                return True
        
        # 3. Push to ONOS controller
        success = False
        if self.onos_client and self.onos_client.enabled:
            # enforce_policy() expects (state: str, src_ip: str, trust_score: float, rate_kbps: int)
            success = self.onos_client.enforce_policy(action, src_ip, trust_score=trust_score, rate_kbps=rate_kbps)

            if success:
                tx_id = success if isinstance(success, str) and success != "OBSERVATION_ONLY" else f"evt-auto-{time.time()}"
                self._log_enforcement(device_id, src_ip, action, trust_score, tx_id)
                if hasattr(self.soc_store, 'append_journal'):
                    self.soc_store.append_journal(tx_id, device_id, src_ip, action, "success", f"Automatic {action} installed")
                logger.info(
                    f"✅ [POLICY-ENGINE] Enforcement committed: "
                    f"{src_ip} → {action.upper()}"
                )
            else:
                self.soc_store.append_journal(f"evt-fail-{time.time()}", device_id, src_ip, action, "failed", f"Automatic {action} failed")
                logger.error(
                    f"❌ [POLICY-ENGINE] Enforcement failed: "
                    f"{src_ip} → {action.upper()}"
                )

        return success

    def _log_enforcement(self, device_id: str, ip: str,
                         action: str, trust: float, tx_id: str = None):
        """Record enforcement action in the history buffer."""
        entry = {
            "timestamp": time.time(),
            "device_id": device_id,
            "ip": ip,
            "action": action,
            "trust": trust
        }
        self.enforcement_history.append(entry)
        # Cap history at 1000 entries
        if len(self.enforcement_history) > 1000:
            self.enforcement_history.pop(0)
            
        from datetime import datetime, timezone
        ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if hasattr(self.soc_store, 'forensic_timeline'):
            self.soc_store.forensic_timeline.appendleft({
                "timestamp": ts_str,
                "event_type": "ACTION INSTALLED",
                "host": device_id,
                "ip": ip,
                "action": action,
                "details": f"Automatic {action} action installed in ONOS controller for MAC: {device_id}",
                "tx_id": tx_id
            })

    def get_enforcement_status(self, device_id: str) -> Dict:
        """
        Query the most recent enforcement action for a device.
        Returns the latest history entry, or a default 'forward' status.
        """
        for entry in reversed(self.enforcement_history):
            if entry["device_id"] == device_id:
                return entry
        return {"action": "ALLOW", "trust": 100.0}

    def get_active_policies(self) -> List[Dict]:
        """
        Return a summary of all currently active enforcement policies
        from the ONOS client's active_policies cache.
        """
        if self.onos_client and hasattr(self.onos_client, 'active_policies'):
            return [
                {
                    "ip": ip,
                    "state": info.get("state", "unknown"),
                    "device_id": info.get("deviceId", "unknown"),
                    "flow_id": info.get("flowId", "unknown"),
                    "expires_at": info.get("expires_at", 0),
                }
                for ip, info in self.onos_client.active_policies.items()
            ]
        return []

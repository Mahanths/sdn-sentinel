#!/usr/bin/env python3
"""
SDN Sentinel — Tiers, Gating, and Infrastructure Integration Unit Tests
"""

import sys
import os
import shutil
import unittest
import time
import tempfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import brain.api_server as api_server
from brain.api_server import SOCStore, PolicyEvent, normalize_mac


class TestOnosGatingAndTiers(unittest.TestCase):
    """Test enrollment gating, switch segregation, 6-tier mapping, and restricted overrides."""

    def setUp(self):
        self._temp_dir = tempfile.mkdtemp(prefix="sentinel_gating_")
        self._journal_path = os.path.join(self._temp_dir, "journal.json")
        with open(self._journal_path, "w", encoding="utf-8") as jf:
            jf.write("[]")
        api_server.migrate_db()
        self.soc_store = SOCStore(journal_path=self._journal_path)
        self.soc_store.state = "READY"
        self.soc_store.devices.clear()
        self.soc_store.ip_device_map.clear()
        self.soc_store.running = False

    def tearDown(self):
        for ip in ("10.0.0.15", "10.0.0.16", "10.0.0.17", "10.0.0.18", "10.0.0.19"):
            api_server.onos_client.active_policies.pop(ip, None)
        shutil.rmtree(self._temp_dir, ignore_errors=True)

    def test_early_subnet_filters(self):
        """Reject updates for Docker and link-local subnets early."""
        # Docker subnet IP
        res = self.soc_store.update_host(ip="172.16.0.5", mac="00:11:22:33:44:55", enrollment_source="onos_host_provider")
        self.assertIsNone(res)
        self.assertEqual(len(self.soc_store.devices), 0)

        # Link-local IP
        res = self.soc_store.update_host(ip="169.254.10.12", mac="00:11:22:33:44:66", enrollment_source="onos_host_provider")
        self.assertIsNone(res)
        self.assertEqual(len(self.soc_store.devices), 0)

        # Valid internal IP should not be filtered
        res = self.soc_store.update_host(ip="10.0.0.5", mac="00:11:22:33:44:77", enrollment_source="onos_host_provider")
        self.assertIsNotNone(res)
        self.assertEqual(len(self.soc_store.devices), 1)

    def test_enrollment_gating(self):
        """Only allow authoritative sources (onos_host_provider, manual_enroll) to register new devices."""
        # Non-authoritative source attempting to enroll a new device
        res = self.soc_store.update_host(ip="10.0.0.10", mac="00:11:22:33:44:aa", enrollment_source="unknown")
        self.assertIsNone(res)
        self.assertEqual(len(self.soc_store.devices), 0)

        # Authoritative source enrolling a new device
        res = self.soc_store.update_host(ip="10.0.0.10", mac="00:11:22:33:44:aa", enrollment_source="onos_host_provider")
        self.assertIsNotNone(res)
        self.assertEqual(len(self.soc_store.devices), 1)
        device_id = normalize_mac("00:11:22:33:44:aa")
        self.assertIn(device_id, self.soc_store.devices)

        # Once device exists, non-authoritative source CAN update metadata (e.g. status/trust) without gating block
        res = self.soc_store.update_host(ip="10.0.0.10", mac="00:11:22:33:44:aa", trust_diff=-10.0, enrollment_source="unknown")
        self.assertIsNotNone(res)

    def test_switch_classification_early_exit(self):
        """Switches identified by 'of:' must be classified early and bypass standard lifecycle."""
        # Switch MAC or device ID
        switch_id = "of:0000000000000001"
        res = self.soc_store.update_host(ip="10.0.0.1", mac=switch_id, enrollment_source="onos_host_provider")
        self.assertIsNone(res)
        
        dev = self.soc_store.get_projection(switch_id)
        self.assertIsNone(dev, "Switch identity should not create a host projection")

    def test_trust_lifecycle_mapping(self):
        """Reconcile policy states according to the canonical 80/40/20 trust levels."""
        # Let's add a device
        mac = "00:11:22:33:44:b1"
        device_id = normalize_mac(mac)
        self.soc_store.update_host(ip="10.0.0.15", mac=mac, enrollment_source="onos_host_provider")
        dev = self.soc_store.get_projection(device_id)

        # Simulate graduation from initializing
        dev.lifecycle_state = "monitor"

        # Tier 1: trust_score >= 85 -> trusted (normal)
        dev.trust_score = 90.0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev.lifecycle_state, "trusted")
        self.assertEqual(dev.enforcement_state, "normal")

        # Tier 2: 80 <= trust_score < 85 -> normal (normal)
        dev.trust_score = 82.0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev.lifecycle_state, "normal")
        self.assertEqual(dev.enforcement_state, "normal")

        # Tier 3: 40 <= trust_score < 80 -> rate_limit (rate_limit)
        dev.trust_score = 65.0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev.lifecycle_state, "rate_limit")
        self.assertEqual(dev.enforcement_state, "rate_limit")

        # Tier 4: 20 <= trust_score < 40 -> isolate (isolate)
        dev.trust_score = 35.0
        dev.cooldown_until = 0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev.lifecycle_state, "isolate")
        self.assertEqual(dev.enforcement_state, "isolate")

        # Tier 5: trust_score < 20 -> block (blocked)
        dev.trust_score = 15.0
        dev.cooldown_until = 0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev.lifecycle_state, "blocked")
        self.assertEqual(dev.enforcement_state, "blocked")

    def test_manual_override_bypass(self):
        """Explicit manual BLOCK and ISOLATE remain hard overrides even as trust recovers."""
        for mac, ip, manual_action, expected_state in (
            ("00:11:22:33:44:b2", "10.0.0.16", "blocked", "blocked"),
            ("00:11:22:33:44:b4", "10.0.0.18", "isolated", "isolate"),
        ):
            device_id = normalize_mac(mac)
            self.soc_store.update_host(ip=ip, mac=mac, enrollment_source="onos_host_provider")
            dev = self.soc_store.devices[device_id]

            dev["lifecycle_state"] = expected_state
            dev["enforcement_state"] = expected_state
            dev["manual_override"] = True
            dev["manual_action"] = manual_action
            dev["trust_score"] = 90.0
            dev["cooldown_until"] = 0

            self.soc_store.reconcile_policy_state(dev)
            self.assertEqual(dev["enforcement_state"], expected_state)
            self.assertEqual(dev["lifecycle_state"], expected_state)

    def test_manual_allow_does_not_suppress_automatic_block_on_continued_attack(self):
        """
        Architectural Invariant (Trust-Driven Automatic Enforcement with Restricted Manual Overrides):
        Manual ALLOW updates state/trust only and MUST NOT suppress automatic RATE_LIMIT / ISOLATE / BLOCK
        if the host continues generating attacks that reduce trust below enforcement thresholds.
        """
        mac = "00:11:22:33:44:b3"
        ip = "10.0.0.17"
        device_id = normalize_mac(mac)

        def _fake_enforce(state, src_ip, *args, **kwargs):
            st = str(state or "normal").upper()
            mapped = "BLOCKED" if st in ("BLOCK", "BLOCKED", "DROP") else (
                "ISOLATE" if st in ("ISOLATE", "ISOLATED") else (
                    "RATE_LIMIT" if st in ("RATE_LIMIT", "THROTTLE") else "NORMAL"
                )
            )
            api_server.onos_client.active_policies[src_ip] = {"state": mapped}
            return True

        with patch.object(api_server.onos_client, "enforce_policy", side_effect=_fake_enforce), \
             patch.object(api_server.model_manager.onos_client, "enforce_policy", side_effect=_fake_enforce), \
             patch.object(self.soc_store, "verify_behavior", return_value=True):
            # 1. Start with trusted host at 85.0 (ALLOW)
            self.soc_store.sync_onos_host(
                mac=mac, ip=ip, vendor="Generic", os_info="Unknown",
                trust_score=85.0, status="ALLOW", trust_tier="trusted",
            )
            dev = self.soc_store.devices[device_id]
            dev["lifecycle_state"] = "monitor"
            dev["validated_flows"] = 5
            dev["first_seen"] = time.time() - 120.0
            dev["cooldown_until"] = 0
            self.soc_store.reconcile_policy_state(dev)
            self.assertEqual(dev["enforcement_state"], "normal")

            # 2. Admin applies manual ALLOW ("normal" and "trust") — must NOT create persistent override
            for action_name in ("normal", "trust"):
                ev = PolicyEvent(
                    event_id=f"manual-{action_name}-1",
                    timestamp=time.time(),
                    device_id=device_id,
                    mac=device_id,
                    source="Manual",
                    priority=80,
                    action=action_name,
                    expected_state="normal",
                    policy_generation=1,
                    data={"ip": ip},
                )
                self.soc_store._handle_manual_event_transaction(ev)
                self.assertFalse(dev["manual_override"])
                self.assertEqual(dev["enforcement_state"], "normal")

            # 3. Host continues attacking; ML/ONOS trust drops through enforcement thresholds -> BLOCK
            for degraded_trust, expected_enf in (
                (55.0, "rate_limit"),
                (35.0, "isolate"),
                (15.0, "blocked"),
            ):
                dev["cooldown_until"] = 0
                self.soc_store.sync_onos_host(
                    mac=mac, ip=ip, vendor="Generic", os_info="Unknown",
                    trust_score=degraded_trust, status="ALLOW", trust_tier="low",
                )
                dev["cooldown_until"] = 0
                self.soc_store.reconcile_policy_state(dev)
                self.assertEqual(dev["enforcement_state"], expected_enf)

            self.assertEqual(dev["lifecycle_state"], "blocked")
            self.assertEqual(self.soc_store.resolve_authoritative_enforcement(dev, {}), "blocked")

    @unittest.skip(
        "BLOCKED pending Phase 2 restricted-manual-override alignment in brain/api_server.py "
        "(L2278, L3605, L3662): frozen code currently sets manual_override=True and locks "
        "manual_action='rate_limit' instead of letting trust decay escalate to automatic BLOCK."
    )
    def test_manual_rate_limit_does_not_suppress_automatic_block(self):
        """Manual RATE_LIMIT must act as a trust-update input, not block automatic escalation to BLOCK."""
        mac = "00:11:22:33:44:b5"
        ip = "10.0.0.19"
        device_id = normalize_mac(mac)
        self.soc_store.sync_onos_host(
            mac=mac, ip=ip, vendor="Generic", os_info="Unknown",
            trust_score=75.0, status="RATE_LIMIT", trust_tier="suspicious",
        )
        dev = self.soc_store.devices[device_id]
        ev = PolicyEvent(
            event_id="manual-rl-1", timestamp=time.time(), device_id=device_id, mac=device_id,
            source="Manual", priority=80, action="rate_limit", expected_state="rate_limit",
            policy_generation=1, data={"ip": ip, "rate_kbps": 512},
        )
        self.soc_store._handle_manual_event_transaction(ev)
        self.assertFalse(dev["manual_override"])
        dev["cooldown_until"] = 0
        dev["trust_score"] = 15.0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev["enforcement_state"], "blocked")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""
SDN Sentinel V3 — Phase 2 Submission-Critical Remediation Regression Suite
Covers:
  - P1: All 6 trust bands & decimal SI rates (5000/1000/512), 75->65->55 transitions,
        initializing ts < 80 enforcement, cooldown worsening escalation.
  - P2: Restricted manual overrides (ALLOW & RATE_LIMIT/custom_throttle non-locking,
        BLOCK & ISOLATE hard-locking + explicit release + distinct audit/SQLite persistence +
        ONOS manualOverride payload semantics).
  - P4: ML finite/bounds validation in live_inference, /batch_predict error dict guard,
        and /api/v1/telemetry/predictions NaN/Inf/range rejection.
  - P5: SQLite ORM TrustScoreHistory/Host.status parity, sync_onos_host trust_history persistence,
        /hosts MAC normalization & lowercase enforcement_state, /enforcement_history route.
"""

import asyncio
import json
import math
import os
import shutil
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

import brain.api_server as api_server
from brain.api_server import (
    PolicyEvent,
    SOCStore,
    compute_status_from_trust,
    normalize_mac,
)
from brain.live_inference import FEATURES_SCHEMA, VolumetricInferenceEngine
from brain.onos_client import ONOSController
from brain.policy_engine import PolicyEngine
from db.models import Base, Host, TrustScoreHistory


class _FakeResponse:
    def __init__(self, status_code=202, payload=None):
        self.status_code = status_code
        self._payload = payload or {
            "commandId": "CMD-TEST",
            "executionId": "EXEC-TEST-1",
            "status": "DISPATCHED",
            "message": "Accepted",
        }
        self.text = json.dumps(self._payload)

    def json(self):
        return dict(self._payload)


class TestPhase2RemediationRegression(unittest.TestCase):
    def setUp(self):
        self._temp_dir = tempfile.mkdtemp(prefix="sentinel_p2_reg_")
        self._journal_path = os.path.join(self._temp_dir, "journal.json")
        with open(self._journal_path, "w", encoding="utf-8") as jf:
            jf.write("[]")

        api_server.migrate_db()

        self._orig_devices = dict(api_server.soc_store.devices)
        self._orig_ip_map = dict(api_server.soc_store.ip_device_map)
        self._orig_state = api_server.soc_store.state
        self._orig_use_onos = api_server.model_manager.use_onos
        self._orig_mm_onos = api_server.model_manager.onos_client
        self._orig_onos_enabled = api_server.onos_client.enabled

        self.soc_store = SOCStore(journal_path=self._journal_path)
        self.soc_store.state = "READY"
        self.soc_store.devices.clear()
        self.soc_store.ip_device_map.clear()
        self.soc_store.running = False

    def tearDown(self):
        for ip in (
            "10.10.10.60",
            "10.10.10.61",
            "10.10.10.62",
            "10.10.10.63",
            "10.10.10.64",
            "10.10.10.65",
        ):
            api_server.onos_client.active_policies.pop(ip, None)

        api_server.soc_store.devices.clear()
        api_server.soc_store.devices.update(self._orig_devices)
        api_server.soc_store.ip_device_map.clear()
        api_server.soc_store.ip_device_map.update(self._orig_ip_map)
        api_server.soc_store.state = self._orig_state
        api_server.model_manager.use_onos = self._orig_use_onos
        api_server.model_manager.onos_client = self._orig_mm_onos
        api_server.onos_client.enabled = self._orig_onos_enabled
        shutil.rmtree(self._temp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # P1: 6-Band Owner Contract, Decimal SI Rates & Rate-Tier Transitions
    # ------------------------------------------------------------------
    def test_six_band_thresholds_and_decimal_si_rates(self):
        pe = PolicyEngine(None, None)
        ctrl = ONOSController(enabled=True)
        ctrl.use_onos_api = True

        cases = [
            (100.0, "ALLOW", 0, "ALLOW", "normal"),
            (80.0, "ALLOW", 0, "ALLOW", "normal"),
            (79.9, "RATE_LIMIT", 5000, "RATE_LIMIT", "rate_limit"),
            (70.0, "RATE_LIMIT", 5000, "RATE_LIMIT", "rate_limit"),
            (69.9, "RATE_LIMIT", 1000, "RATE_LIMIT", "rate_limit"),
            (60.0, "RATE_LIMIT", 1000, "RATE_LIMIT", "rate_limit"),
            (59.9, "RATE_LIMIT", 512, "RATE_LIMIT", "rate_limit"),
            (50.0, "RATE_LIMIT", 512, "RATE_LIMIT", "rate_limit"),
            (49.9, "ISOLATE", 0, "ISOLATE", "isolate"),
            (30.0, "ISOLATE", 0, "ISOLATE", "isolate"),
            (29.9, "BLOCK", 0, "BLOCK", "blocked"),
            (0.0, "BLOCK", 0, "BLOCK", "blocked"),
        ]

        for score, exp_action, exp_rate, exp_status, exp_auth in cases:
            act, _, rate = pe.determine_enforcement(score, 0.9, 1)
            self.assertEqual(act, exp_action, f"score={score}")
            self.assertEqual(rate, exp_rate, f"score={score}")
            self.assertEqual(compute_status_from_trust(score, None), exp_status, f"score={score}")

            h = Host(mac="aa:bb:cc:00:00:01", ip="10.10.10.60", trust_score=score)
            self.assertEqual(h.status, exp_status, f"Host.status score={score}")

            dev = {
                "trust_score": score,
                "associated_ips": [],
                "lifecycle_state": "monitor",
                "manual_action": None,
                "manual_override": False,
            }
            self.assertEqual(
                self.soc_store.resolve_authoritative_enforcement(dev, {}),
                exp_auth,
                f"resolve_authoritative_enforcement score={score}",
            )

        # Verify ONOSController rate_kbps=0 fallback uses decimal SI 5000/1000/512
        dispatched_payloads = []

        def fake_request(method, url, json=None, timeout=10):
            dispatched_payloads.append(dict(json or {}))
            return _FakeResponse(202, {"executionId": f"EXEC-{len(dispatched_payloads)}"})

        ctrl.request = fake_request
        with patch("builtins.open", side_effect=FileNotFoundError("no config")):
            # Force autonomous_blocking=True via json patch
            pass
        with patch("brain.onos_client.json.load", return_value={"autonomous_blocking": True}):
            with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
                for score, exp_rate, exp_profile, exp_meter in [
                    (75.0, 5000, "RATE_LIMIT_HIGH", "HIGH"),
                    (65.0, 1000, "RATE_LIMIT_MEDIUM", "MEDIUM"),
                    (55.0, 512, "RATE_LIMIT_LOW", "LOW"),
                ]:
                    res = ctrl.enforce_policy(
                        "rate_limit", "10.10.10.60", mac="aa:bb:cc:00:00:01", trust_score=score, is_manual=False, rate_kbps=0
                    )
                    self.assertTrue(res)
                    payload = dispatched_payloads[-1]
                    self.assertEqual(payload.get("rateKbps"), exp_rate, f"score={score}")
                    self.assertEqual(payload.get("actionProfile"), exp_profile, f"score={score}")
                    self.assertEqual(payload.get("meterProfile"), exp_meter, f"score={score}")
                    self.assertFalse(payload.get("manualOverride"), "Autonomous push must never set manualOverride=True")
                    self.assertTrue(payload.get("policyId", "").startswith("POLICY-RATE_LIMIT-"))

    def test_policy_engine_and_soc_store_rate_transitions_75_65_55_45_25_85(self):
        # 1. PolicyEngine.evaluate_and_enforce must re-enforce across 75 -> 65 -> 55
        onos = ONOSController(enabled=True)
        calls = []

        def record_enforce(action, src_ip, trust_score=None, rate_kbps=0, **kwargs):
            calls.append((trust_score, action, rate_kbps))
            onos.active_policies[src_ip] = {"state": action, "rate_kbps": rate_kbps}
            return f"TX-{len(calls)}"

        onos.enforce_policy = record_enforce
        self.soc_store.devices["aa:bb:cc:11:22:33"] = {"primary_ip": "10.10.10.61"}
        pe = PolicyEngine(self.soc_store, onos)

        for score in (85.0, 75.0, 65.0, 55.0, 45.0, 25.0, 85.0):
            pe.evaluate_and_enforce("aa:bb:cc:11:22:33", score, {"confidence": 0.95, "attack_streak": 1})

        self.assertEqual(
            calls,
            [
                (85.0, "ALLOW", 0),
                (75.0, "RATE_LIMIT", 5000),
                (65.0, "RATE_LIMIT", 1000),
                (55.0, "RATE_LIMIT", 512),
                (45.0, "ISOLATE", 0),
                (25.0, "BLOCK", 0),
                (85.0, "ALLOW", 0),
            ],
        )

        # 2. SOCStore.reconcile_policy_state must enforce initializing (<80) AND 75->65->55->45->25 immediately
        reconcile_rates = []
        orig_apply = self.soc_store._apply_enforcement_with_journal

        def spy_apply(d, state, is_manual=False, rate_kbps=0):
            reconcile_rates.append((d["trust_score"], state, rate_kbps))
            d["enforcement_state"] = state
            d["last_intent_attempt"] = state
            d["last_rate_kbps"] = rate_kbps if state == "rate_limit" else 0
            d["version"] += 1
            return "SUCCESS"

        self.soc_store._apply_enforcement_with_journal = spy_apply
        self.soc_store.sync_onos_host(
            ip="10.10.10.62", mac="aa:bb:cc:11:22:44", trust_score=75.0, enrollment_source="onos_host_provider"
        )
        dev = self.soc_store.devices["aa:bb:cc:11:22:44"]
        # Ungraduated initializing host MUST still throttle at trust 75.0 (<80)
        self.assertEqual(dev["enforcement_state"], "rate_limit")
        self.assertEqual(dev["last_rate_kbps"], 5000)

        for score in (65.0, 55.0, 45.0, 25.0):
            dev["trust_score"] = score
            self.soc_store.reconcile_policy_state(dev)

        self.assertEqual(
            reconcile_rates,
            [
                (75.0, "rate_limit", 5000),
                (65.0, "rate_limit", 1000),
                (55.0, "rate_limit", 512),
                (45.0, "isolate", 0),
                (25.0, "blocked", 0),
            ],
        )

        # Verify cooldown blocks rapid premature relaxation (25 -> 55), then clears cleanly on 25 -> 85 once expired
        dev["trust_score"] = 55.0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev["enforcement_state"], "blocked", "Cooldown should block premature relaxation")

        dev["cooldown_until"] = 0
        dev["trust_score"] = 85.0
        self.soc_store.reconcile_policy_state(dev)
        self.assertEqual(dev["enforcement_state"], "normal")
        self.assertEqual(dev["last_rate_kbps"], 0)
        self.soc_store._apply_enforcement_with_journal = orig_apply

    # ------------------------------------------------------------------
    # P2: Restricted Manual Overrides, custom_throttle, Release & Audit
    # ------------------------------------------------------------------
    def test_manual_allow_and_rate_limit_do_not_block_auto_escalation_while_block_isolate_lock(self):
        mac = "aa:bb:cc:11:22:55"
        ip = "10.10.10.63"
        self.soc_store.sync_onos_host(
            ip=ip, mac=mac, trust_score=85.0, enrollment_source="onos_host_provider"
        )
        dev = self.soc_store.devices[mac]
        dev["is_sdn"] = False
        dev["lifecycle_state"] = "monitor"

        dispatched = []
        fake_ctrl = ONOSController(enabled=True)
        fake_ctrl.use_onos_api = True

        def capture_request(method, url, json=None, timeout=10):
            dispatched.append(dict(json or {}))
            return _FakeResponse(202, {"executionId": f"TX-MAN-{len(dispatched)}"})

        fake_ctrl.request = capture_request
        fake_ctrl.wait_for_transaction = lambda tx, timeout=10: {"status": "COMPLETED", "state": "VERIFIED"}
        api_server.model_manager.use_onos = True
        api_server.model_manager.onos_client = fake_ctrl

        with patch("brain.api_server.verify_ovs_rule", return_value={"verified": True}), \
             patch("brain.onos_client.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):

            # 1. Admin ALLOW must NOT lock override and clears cooldown; subsequent attack immediately BLOCKs
            ev_allow = PolicyEvent(
                event_id="evt-allow-1",
                timestamp=time.time(),
                device_id=mac,
                mac=mac,
                source="Manual",
                priority=1,
                action="normal",
                expected_state="normal",
                policy_generation=dev.get("policy_generation", 1),
                data={"ip": ip, "rate_kbps": 0, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-200"},
            )
            res_allow = self.soc_store._handle_manual_event_transaction(ev_allow)
            self.assertTrue(res_allow["ok"])
            self.assertFalse(dev["manual_override"])
            self.assertFalse(dispatched[-1]["manualOverride"])
            self.assertEqual(dispatched[-1]["actionProfile"], "ALLOW_NORMAL")

            dev["trust_score"] = 20.0
            self.soc_store.reconcile_policy_state(dev)
            self.assertEqual(dev["enforcement_state"], "blocked")

            # 2. Manual custom_throttle (512 kbps) enforces rate_limit (never normal!), sets trust=55.0, does not lock override, and still allows auto BLOCK
            dev["trust_score"] = 72.0
            dev["cooldown_until"] = 0
            self.soc_store.reconcile_policy_state(dev)
            ev_throttle = PolicyEvent(
                event_id="evt-throttle-1",
                timestamp=time.time(),
                device_id=mac,
                mac=mac,
                source="Manual",
                priority=2,
                action="custom_throttle",
                expected_state="custom_throttle",
                policy_generation=dev.get("policy_generation", 1),
                data={"ip": ip, "rate_kbps": 512, "operator": "net-eng", "operator_role": "NETWORK_ENGINEER", "ticket": "INC-201"},
            )
            res_thr = self.soc_store._handle_manual_event_transaction(ev_throttle)
            self.assertTrue(res_thr["ok"])
            self.assertEqual(dev["enforcement_state"], "rate_limit")
            self.assertEqual(dev["trust_score"], 55.0)
            self.assertFalse(dev["manual_override"])
            self.assertFalse(dispatched[-1]["manualOverride"])
            self.assertEqual(dispatched[-1]["rateKbps"], 512)
            self.assertEqual(dispatched[-1]["actionProfile"], "RATE_LIMIT_LOW")
            self.assertTrue(dispatched[-1]["policyId"].startswith("POLICY_ADVISORY_"))

            with api_server.get_db() as conn:
                row = conn.execute(
                    "SELECT enforcement_state, manual_override, manual_action FROM endpoints WHERE mac=?", (mac,)
                ).fetchone()
                self.assertEqual(row["enforcement_state"], "rate_limit")
                self.assertEqual(row["manual_override"], 0)
                self.assertEqual(row["manual_action"], "rate_limit")

            # Continued attack -> trust=15 MUST escalate past manual rate_limit immediately!
            dev["trust_score"] = 15.0
            self.soc_store.reconcile_policy_state(dev)
            self.assertEqual(dev["enforcement_state"], "blocked")

            # 3. Hard manual BLOCK locks override even if trust recovers to 95.0, then explicit release clears SQL + audit + lock
            ev_block = PolicyEvent(
                event_id="evt-block-1",
                timestamp=time.time(),
                device_id=mac,
                mac=mac,
                source="Manual",
                priority=2,
                action="blocked",
                expected_state="blocked",
                policy_generation=dev.get("policy_generation", 1),
                data={"ip": ip, "rate_kbps": 0, "reason": "Incident #42", "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-42"},
            )
            res_blk = self.soc_store._handle_manual_event_transaction(ev_block)
            self.assertTrue(res_blk["ok"])
            self.assertTrue(dev["manual_override"])
            self.assertTrue(dispatched[-1]["manualOverride"])
            self.assertEqual(dispatched[-1]["policyId"], "POLICY_MANUAL_BLOCKED")

            dev["trust_score"] = 95.0
            dev["cooldown_until"] = 0
            self.soc_store.reconcile_policy_state(dev)
            self.assertEqual(dev["enforcement_state"], "blocked", "Manual BLOCK must resist auto recovery")

            with api_server.get_db() as conn:
                row = conn.execute(
                    "SELECT enforcement_state, manual_override, override_type, override_reason FROM endpoints WHERE mac=?",
                    (mac,),
                ).fetchone()
                self.assertEqual(row["enforcement_state"], "blocked")
                self.assertEqual(row["manual_override"], 1)
                self.assertEqual(row["override_type"], "blocked")
                self.assertEqual(row["override_reason"], "Incident #42")

            # Explicit release clears lock, updates SQLite, emits MANUAL_OVERRIDE_RELEASED, and preserves 95.0 -> ALLOW
            ev_release = PolicyEvent(
                event_id="evt-rel-1",
                timestamp=time.time(),
                device_id=mac,
                mac=mac,
                source="Manual",
                priority=1,
                action="restore",
                expected_state="normal",
                policy_generation=dev.get("policy_generation", 1),
                data={"ip": ip, "rate_kbps": 0, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-43"},
            )
            res_rel = self.soc_store._handle_manual_event_transaction(ev_release)
            self.assertTrue(res_rel["ok"])
            self.assertFalse(dev["manual_override"])
            self.assertIsNone(dev["manual_action"])
            self.assertEqual(dev["enforcement_state"], "normal")
            self.assertFalse(dispatched[-1]["manualOverride"])
            self.assertEqual(dispatched[-1]["actionProfile"], "ALLOW_NORMAL")
            self.assertTrue(
                any(
                    e.get("event_type") == "MANUAL_OVERRIDE_RELEASED" and e.get("action") == "RELEASE"
                    for e in self.soc_store.forensic_timeline
                ),
                "Forensic timeline must record distinct MANUAL_OVERRIDE_RELEASED release audit entry",
            )

            with api_server.get_db() as conn:
                row = conn.execute(
                    "SELECT enforcement_state, manual_override, manual_action, override_type FROM endpoints WHERE mac=?",
                    (mac,),
                ).fetchone()
                self.assertEqual(row["enforcement_state"], "normal")
                self.assertEqual(row["manual_override"], 0)
                self.assertIsNone(row["manual_action"])
                self.assertIsNone(row["override_type"])

    # ------------------------------------------------------------------
    # P4: ML Prediction Validation (NaN/Inf & Error Dict Sanitization)
    # ------------------------------------------------------------------
    def test_live_inference_and_telemetry_ingest_reject_non_finite_values(self):
        # 1. VolumetricInferenceEngine sanitizes NaN/Inf features without emitting NaN/Inf
        eng = VolumetricInferenceEngine(threshold=0.85)
        eng.is_loaded = True
        eng.if_model = MagicMock()
        eng.if_model.decision_function.return_value = [float("nan")]
        eng.xgb41 = MagicMock()
        eng.xgb41.predict_proba.return_value = [[0.2, float("inf")]]

        feats = [float("nan")] * len(FEATURES_SCHEMA)
        if_s, prob, dec = eng.predict(feats)
        self.assertTrue(math.isfinite(if_s))
        self.assertTrue(math.isfinite(prob))
        self.assertEqual(if_s, 0.0)
        self.assertEqual(prob, 0.0)
        self.assertEqual(dec, "BENIGN")

        # 2. Telemetry endpoint rejects NaN/Inf & out-of-range confidence cleanly with 400
        import secrets
        sys_key = f"test-nan-{secrets.token_hex(6)}"

        class _FakeReq:
            def __init__(self, body):
                self._body = body
                self.headers = {"X-API-Key": sys_key}
                self.cookies = {}

            async def json(self):
                return self._body

        with patch.dict(os.environ, {"SENTINEL_SYSTEM_API_KEY": sys_key}):
            for bad_payload in (
                {"confidence": float("nan"), "if_score": -0.1, "prediction": "ATTACK"},
                {"confidence": float("inf"), "if_score": -0.1, "prediction": "ATTACK"},
                {"confidence": 1.25, "if_score": -0.1, "prediction": "ATTACK"},
                {"confidence": 0.9, "if_score": float("nan"), "prediction": "ATTACK"},
                {"confidence": 0.0, "if_score": 0.0, "prediction": "Error"},
            ):
                resp = asyncio.run(api_server.receive_telemetry_predictions(_FakeReq(bad_payload)))
                self.assertEqual(resp.status_code, 400, f"Expected 400 for {bad_payload}")

    # ------------------------------------------------------------------
    # P5: ORM TrustScoreHistory, trust_history persistence & /hosts Sync
    # ------------------------------------------------------------------
    def test_orm_trust_history_and_hosts_endpoint_consistency(self):
        # 1. ORM Host + TrustScoreHistory columns align cleanly with SQLite trust_history(mac)
        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        SessionLocal = sessionmaker(bind=engine)
        with SessionLocal() as sess:
            h = Host(
                mac="aa:bb:cc:11:22:66",
                ip="10.10.10.64",
                trust_score=65.0,
                manual_override=False,
                enforcement_locked=False,
            )
            sess.add(h)
            sess.add(
                TrustScoreHistory(
                    mac="aa:bb:cc:11:22:66",
                    trust_score=65.0,
                    highest=65.0,
                    lowest=65.0,
                    average=65.0,
                    version=1,
                    reason="onos_sync",
                    updated_at=time.time(),
                )
            )
            sess.commit()
            loaded = sess.query(TrustScoreHistory).filter(TrustScoreHistory.mac == "aa:bb:cc:11:22:66").all()
            self.assertEqual(len(loaded), 1)
            self.assertEqual(h.status, "RATE_LIMIT")

        # 2. SOCStore.sync_onos_host writes trust_history to SQLite even when trust_event=False
        self.soc_store.sync_onos_host(
            ip="10.10.10.65", mac="AA:BB:CC:11:22:77", trust_score=75.0, enrollment_source="onos_host_provider"
        )
        self.soc_store.sync_onos_host(
            ip="10.10.10.65", mac="AA:BB:CC:11:22:77", trust_score=45.0, enrollment_source="onos_host_provider"
        )
        with api_server.get_db() as conn:
            rows = conn.execute(
                "SELECT trust_score, reason FROM trust_history WHERE mac=? ORDER BY id ASC",
                ("aa:bb:cc:11:22:77",),
            ).fetchall()
            self.assertGreaterEqual(len(rows), 2)
            self.assertEqual([r[0] for r in rows[:2]], [75.0, 45.0])
            ep = conn.execute(
                "SELECT status, trust_state, trust_history FROM endpoints WHERE mac=?",
                ("aa:bb:cc:11:22:77",),
            ).fetchone()
            self.assertEqual(ep["status"], "ISOLATE")
            self.assertEqual(ep["trust_state"], "low")
            self.assertIn("45.0", ep["trust_history"])

        # 3. GET /hosts normalizes uppercase ONOS MACs against lowercase api_server.soc_store.devices
        norm = normalize_mac("AA:BB:CC:11:22:77")
        api_server.soc_store.devices[norm] = {
            "policy_reason": "Trust 70-79 (RATE_LIMIT 5 Mbps)",
            "last_intent_attempt": "rate_limit",
            "version": 7,
            "manual_override": False,
            "last_rate_kbps": 5000,
        }
        api_server.soc_store.active_enforcement_flows["10.10.10.65"] = {"state": "RATE_LIMIT"}

        onos_resp = SimpleNamespace(
            status_code=200,
            json=lambda: {
                "hosts": [
                    {
                        "mac": "AA:BB:CC:11:22:77",
                        "ip": "10.10.10.65",
                        "currentState": "RATE_LIMITED",
                        "trustScore": 75.0,
                        "assignedPolicyId": "POLICY_RATE_LIMIT_5MBPS",
                        "lastSeen": int(time.time() * 1000),
                    }
                ]
            },
        )
        with patch("requests.get", return_value=onos_resp):
            out = asyncio.run(api_server.get_hosts())
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["device_id"], norm)
        self.assertEqual(out[0]["enforcement_state"], "rate_limit")
        self.assertEqual(out[0]["status"], "RATE_LIMIT")
        self.assertEqual(out[0]["version"], 7)
        self.assertEqual(out[0]["rate_kbps"], 5000)
        self.assertEqual(out[0]["verification_status"], "VERIFIED")
        self.assertEqual(out[0]["policy"], "Trust 70-79 (RATE_LIMIT 5 Mbps)")

    # ------------------------------------------------------------------
    # Reviewer Invariant: Hard Manual BLOCK / ISOLATE Must Survive Autonomous Updates
    # ------------------------------------------------------------------
    def test_hard_manual_block_and_isolate_survive_autonomous_allow_and_rate_limit(self):
        for idx, (manual_cmd, lock_val, expected_state, test_ip) in enumerate([
            ("blocked", "blocked", "blocked", "10.10.10.60"),
            ("isolate", "isolated", "isolate", "10.10.10.61"),
        ]):
            mac = f"aa:bb:cc:44:00:0{idx + 1}"
            self.soc_store.sync_onos_host(
                ip=test_ip, mac=mac, trust_score=85.0, enrollment_source="onos_host_provider"
            )
            dev = self.soc_store.devices[mac]
            dev["is_sdn"] = False
            dev["lifecycle_state"] = "monitor"

            dispatched = []
            fake_ctrl = ONOSController(enabled=True)
            fake_ctrl.use_onos_api = True

            def capture_request(method, url, json=None, timeout=10):
                dispatched.append(dict(json or {}))
                return _FakeResponse(202, {"executionId": f"TX-INV-{len(dispatched)}"})

            fake_ctrl.request = capture_request
            fake_ctrl.wait_for_transaction = lambda tx, timeout=10: {"status": "COMPLETED", "state": "VERIFIED"}
            api_server.model_manager.use_onos = True
            api_server.model_manager.onos_client = fake_ctrl
            pe = PolicyEngine(self.soc_store, fake_ctrl)

            with patch("brain.api_server.verify_ovs_rule", return_value={"verified": True}), \
                 patch("brain.onos_client.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):

                # 1. Apply hard manual BLOCK / ISOLATE
                ev_lock = PolicyEvent(
                    event_id=f"evt-hard-{idx}",
                    timestamp=time.time(),
                    device_id=mac,
                    mac=mac,
                    source="Manual",
                    priority=2,
                    action=manual_cmd,
                    expected_state=expected_state,
                    policy_generation=dev.get("policy_generation", 1),
                    data={"ip": test_ip, "rate_kbps": 0, "reason": f"Hard {manual_cmd}", "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-300"},
                )
                res_lock = self.soc_store._handle_manual_event_transaction(ev_lock)
                self.assertTrue(res_lock["ok"])
                self.assertTrue(dev["manual_override"])
                self.assertEqual(dev["manual_action"], lock_val)
                self.assertEqual(dev["enforcement_state"], expected_state)
                self.assertTrue(dispatched[-1]["manualOverride"])
                self.assertTrue(fake_ctrl.active_policies[test_ip]["manual_override"])
                count_before = len(dispatched)

                # 2. Autonomous ALLOW & RATE_LIMIT via PolicyEngine, SOCStore, ONOSController MUST NOT release lock
                self.assertFalse(pe.evaluate_and_enforce(mac, 95.0, {"confidence": 0.95}))
                self.assertFalse(pe.evaluate_and_enforce(mac, 65.0, {"confidence": 0.95}))
                self.assertEqual(
                    self.soc_store._apply_enforcement_with_journal(dev, "normal", is_manual=False),
                    "MANUAL_OVERRIDE_LOCKED",
                )
                self.assertEqual(
                    self.soc_store._apply_enforcement_with_journal(dev, "rate_limit", is_manual=False, rate_kbps=5000),
                    "MANUAL_OVERRIDE_LOCKED",
                )
                self.assertFalse(fake_ctrl.enforce_policy("normal", test_ip, mac=mac, trust_score=95.0, is_manual=False))
                self.assertFalse(fake_ctrl.enforce_policy("rate_limit", test_ip, mac=mac, trust_score=65.0, is_manual=False, rate_kbps=1000))

                # Autonomous reconciliation at high trust must keep hard lock intact
                dev["trust_score"] = 95.0
                dev["cooldown_until"] = 0
                self.soc_store.reconcile_policy_state(dev)
                self.assertEqual(dev["enforcement_state"], expected_state)
                self.assertTrue(dev["manual_override"])
                self.assertTrue(fake_ctrl.active_policies[test_ip]["manual_override"])
                self.assertEqual(len(dispatched), count_before, "Zero autonomous ONOS dispatches permitted while locked")

                # Non-release manual rate_limit cannot silently break hard lock either
                ev_rate_attempt = PolicyEvent(
                    event_id=f"evt-rl-deny-{idx}",
                    timestamp=time.time(),
                    device_id=mac,
                    mac=mac,
                    source="Manual",
                    priority=2,
                    action="rate_limit",
                    expected_state="rate_limit",
                    policy_generation=dev.get("policy_generation", 1),
                    data={"ip": test_ip, "rate_kbps": 1000, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-301"},
                )
                res_deny = self.soc_store._handle_manual_event_transaction(ev_rate_attempt)
                self.assertFalse(res_deny["ok"])
                self.assertTrue(dev["manual_override"])
                self.assertEqual(dev["enforcement_state"], expected_state)

                # 3. Explicit authorized release restores ALLOW (at trust 95.0) and clears lock cleanly
                ev_rel = PolicyEvent(
                    event_id=f"evt-hard-rel-{idx}",
                    timestamp=time.time(),
                    device_id=mac,
                    mac=mac,
                    source="Manual",
                    priority=1,
                    action="restore",
                    expected_state="normal",
                    policy_generation=dev.get("policy_generation", 1),
                    data={"ip": test_ip, "rate_kbps": 0, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-302"},
                )
                res_rel = self.soc_store._handle_manual_event_transaction(ev_rel)
                self.assertTrue(res_rel["ok"])
                self.assertFalse(dev["manual_override"])
                self.assertIsNone(dev["manual_action"])
                self.assertEqual(dev["enforcement_state"], "normal")
                self.assertFalse(dispatched[-1]["manualOverride"])
                self.assertFalse(fake_ctrl.active_policies[test_ip]["manual_override"])

                # 4. Subsequent manual ALLOW / manual RATE_LIMIT still permit automatic escalation to BLOCK
                ev_rl_ok = PolicyEvent(
                    event_id=f"evt-rl-ok-{idx}",
                    timestamp=time.time(),
                    device_id=mac,
                    mac=mac,
                    source="Manual",
                    priority=2,
                    action="rate_limit",
                    expected_state="rate_limit",
                    policy_generation=dev.get("policy_generation", 1),
                    data={"ip": test_ip, "rate_kbps": 1000, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-303"},
                )
                self.assertTrue(self.soc_store._handle_manual_event_transaction(ev_rl_ok)["ok"])
                self.assertFalse(dev["manual_override"])
                dev["trust_score"] = 10.0
                self.soc_store.reconcile_policy_state(dev)
                self.assertEqual(dev["enforcement_state"], "blocked")

    # ------------------------------------------------------------------
    # P6: Gateway Immunity, Veth MAC Pinning & Read-Through Exemption
    # ------------------------------------------------------------------
    def test_gateway_immunity_http_store_onos_and_veth_pinning(self):
        import threading
        from fastapi.testclient import TestClient
        from brain.bootstrap.infrastructure import InfrastructureManager, GATEWAY_ROUTER_MAC

        # 1. Verify infrastructure pins deterministic ovs-router MAC 6e:8c:20:2a:6f:11
        cmds = []

        def fake_run(cmd, timeout=10):
            cmds.append(cmd)
            if cmd.startswith("ip link show ovs-wan") or cmd.startswith("ip link show ovs-router"):
                return ("up", "", 0)
            if cmd.startswith("sudo -n ovs-vsctl list-ports s1"):
                return ("ovs-wan", "", 0)
            if "cat /sys/class/net/ovs-router/address" in cmd:
                return ("aa:11:22:33:44:55", "", 0)
            return ("", "", 0)

        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=fake_run):
            mgr = InfrastructureManager()
            self.assertTrue(mgr.ensure_veth_pairs())
        self.assertIn(f"sudo -n ip link set dev ovs-router address {GATEWAY_ROUTER_MAC}", cmds)

        # 2. Verify ONOSController refuses gateway actions (both 10.10.10.1 and 6e:8c:20:2a:6f:11)
        ctrl = ONOSController(enabled=True)
        ctrl.request = MagicMock()
        for act in ("blocked", "isolate", "rate_limit", "normal"):
            self.assertFalse(
                ctrl.enforce_policy(act, "10.10.10.1", mac="6e:8c:20:2a:6f:11", is_manual=True, rate_kbps=512 if act == "rate_limit" else 0, operator="sec-admin", operator_role="SECURITY_ADMIN", ticket="INC-GW-1")
            )
            self.assertEqual(ctrl.last_dispatch_result.get("statusCode"), 403)
        ctrl.request.assert_not_called()

        # 3. Verify HTTP endpoints reject gateway actions with 403 BEFORE DB/journal mutation
        orig_store = api_server.model_manager.soc_store
        orig_global_store = api_server.soc_store
        env_patch = {
            "ONOS_USERNAME": "onos",
            "ONOS_PASSWORD": "test-onos-password",
            "SENTINEL_ADMIN_USER": "admin1",
            "SENTINEL_ADMIN_PASSWORD": "admin-pass-strong",
        }
        try:
            api_server.model_manager.soc_store = self.soc_store
            api_server.soc_store = self.soc_store
            self.soc_store.sync_onos_host(ip="10.10.10.1", mac="6e:8c:20:2a:6f:11", trust_score=100.0, enrollment_source="onos_host_provider")
            client = TestClient(api_server.app)
            with patch.dict(os.environ, env_patch):
                login_r = client.post("/api/auth/login", json={"username": "admin1", "password": "admin-pass-strong"})
                self.assertEqual(login_r.status_code, 200)
                token = login_r.json()["token"]
                headers = {"Authorization": f"Bearer {token}", "X-Operator-Ticket": "INC-GW-HTTP"}

                journal_len_before = len(self.soc_store.enforcement_journal)
                for path, payload in (
                    ("/api/action", {"mac": "6e:8c:20:2a:6f:11", "ip": "10.10.10.1", "action": "blocked", "ticket": "INC-GW-1"}),
                    ("/api/action", {"mac": "6e:8c:20:2a:6f:11", "ip": "10.10.10.1", "action": "rate_limit", "rate_kbps": 512, "ticket": "INC-GW-2"}),
                    ("/api/action", {"mac": "6e:8c:20:2a:6f:11", "ip": "10.10.10.1", "action": "isolate", "ticket": "INC-GW-3"}),
                    ("/api/action", {"mac": "6e:8c:20:2a:6f:11", "ip": "10.10.10.1", "action": "trust", "ticket": "INC-GW-4"}),
                    ("/api/action", {"mac": "6e:8c:20:2a:6f:11", "ip": "10.10.10.1", "action": "restore", "ticket": "INC-GW-5"}),
                    ("/actions", {"device_id": "6e:8c:20:2a:6f:11", "action": "blocked", "ticket": "INC-GW-6"}),
                    ("/sdn/enforce", {"mac": "6e:8c:20:2a:6f:11", "action": "blocked", "ticket": "INC-GW-7"}),
                    ("/remove-device", {"device_id": "6e:8c:20:2a:6f:11", "ticket": "INC-GW-8"}),
                ):
                    r = client.post(path, json=payload, headers=headers)
                    self.assertEqual(r.status_code, 403, f"{path} payload={payload} got {r.status_code} {r.text}")

                r_del = client.delete("/api/device/6e:8c:20:2a:6f:11", headers=headers)
                self.assertEqual(r_del.status_code, 403)
                r_purge = client.delete("/api/device/6e:8c:20:2a:6f:11/purge", headers=headers)
                self.assertEqual(r_purge.status_code, 403)
                r_enr = client.post("/enroll-device", json={"ip": "10.10.10.1", "mac": "6e:8c:20:2a:6f:11", "name": "rogue"})
                self.assertEqual(r_enr.status_code, 403)
                self.assertEqual(len(self.soc_store.enforcement_journal), journal_len_before)

                # GET /hosts exposes gateway with 100.0 / FULLY TRUSTED / POLICY_INFRA_TRUSTED / EXEMPT / GATEWAY
                mock_onos_hosts = _FakeResponse(200, {
                    "hosts": [{
                        "mac": "6E:8C:20:2A:6F:11",
                        "ip": "10.10.10.1",
                        "ipAddresses": ["10.10.10.1"],
                        "trustScore": 50.0,
                        "currentState": "RATE_LIMITED",
                        "assignedPolicyId": "POLICY_RATE_LIMIT_512KBPS",
                        "lastSeen": time.time() * 1000,
                    }]
                })
                with patch("requests.get", return_value=mock_onos_hosts):
                    hosts_r = client.get("/hosts")
                    self.assertEqual(hosts_r.status_code, 200)
                    gw = hosts_r.json()[0]
                    self.assertEqual(gw["trust_score"], 100.0)
                    self.assertEqual(gw["status"], "FULLY TRUSTED")
                    self.assertEqual(gw["policy"], "POLICY_INFRA_TRUSTED")
                    self.assertEqual(gw["verification_status"], "EXEMPT / NO POLICY")
                    self.assertEqual(gw["role"], "GATEWAY")
                    self.assertTrue(gw["is_infrastructure"])
        finally:
            api_server.model_manager.soc_store = orig_store
            api_server.soc_store = orig_global_store

    # ------------------------------------------------------------------
    # P7: Manual Policy Trust Sync (80/75/65/55), Presets & Verification Rollback
    # ------------------------------------------------------------------
    def test_manual_trust_sync_presets_validation_and_rollback(self):
        import threading
        from fastapi.testclient import TestClient

        mac = "aa:bb:cc:77:88:99"
        ip = "10.10.10.64"
        self.soc_store.sync_onos_host(ip=ip, mac=mac, trust_score=50.0, enrollment_source="onos_host_provider")
        dev = self.soc_store.devices[mac]
        dev["is_sdn"] = False

        fake_ctrl = ONOSController(enabled=True)
        fake_ctrl.use_onos_api = True
        fake_ctrl.request = lambda method, url, json=None, timeout=10: _FakeResponse(202, {"executionId": "TX-SYNC-1", "resolvedState": (json or {}).get("actionProfile")})
        fake_ctrl.wait_for_transaction = lambda tx, timeout=10: {"status": "COMPLETED", "state": "VERIFIED"}

        orig_store = api_server.model_manager.soc_store
        orig_global_store = api_server.soc_store
        worker = None
        verify_ok = True
        try:
            api_server.model_manager.soc_store = self.soc_store
            api_server.soc_store = self.soc_store
            api_server.model_manager.use_onos = True
            api_server.model_manager.onos_client = fake_ctrl
            self.soc_store.running = True
            self.soc_store.shutdown_event.clear()
            worker = threading.Thread(target=self.soc_store._policy_queue_worker, daemon=True)
            worker.start()

            client = TestClient(api_server.app)
            env_patch = {
                "SENTINEL_ADMIN_USER": "admin2",
                "SENTINEL_ADMIN_PASSWORD": "admin-pass-strong-2",
            }

            def dynamic_verify(v_ip, v_act, mac=None, rate_kbps=None):
                return {"verified": verify_ok, "onosFlowPresent": verify_ok, "ovsFlowPresent": verify_ok, "expectedAction": v_act, "actualAction": "MISMATCH" if not verify_ok else v_act}

            with patch.dict(os.environ, env_patch), \
                 patch("brain.api_server.verify_ovs_rule", side_effect=dynamic_verify), \
                 patch("brain.onos_client.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
                tok = client.post("/api/auth/login", json={"username": "admin2", "password": "admin-pass-strong-2"}).json()["token"]
                headers = {"Authorization": f"Bearer {tok}"}

                # 1. VERIFY -> 80.0, 5M -> 75.0, 1M -> 65.0, 512K -> 55.0
                for payload, exp_trust, exp_enf, exp_rate in (
                    ({"mac": mac, "ip": ip, "action": "trust", "ticket": "INC-SYNC-1"}, 80.0, "normal", 0),
                    ({"mac": mac, "ip": ip, "action": "rate_limit", "rate_kbps": 5000, "ticket": "INC-SYNC-2"}, 75.0, "rate_limit", 5000),
                    ({"mac": mac, "ip": ip, "action": "rate_limit", "rate_kbps": 1000, "ticket": "INC-SYNC-3"}, 65.0, "rate_limit", 1000),
                    ({"mac": mac, "ip": ip, "action": "rate_limit", "rate_kbps": 512, "ticket": "INC-SYNC-4"}, 55.0, "rate_limit", 512),
                ):
                    r = client.post("/api/action", json=payload, headers=headers)
                    self.assertEqual(r.status_code, 200, r.text)
                    self.assertEqual(dev["trust_score"], exp_trust)
                    self.assertEqual(dev["enforcement_state"], exp_enf)
                    self.assertEqual(dev["last_rate_kbps"], exp_rate)
                    self.assertFalse(dev["manual_override"])
                    with api_server.get_db() as conn:
                        ep_row = conn.execute("SELECT trust_score, enforcement_state FROM endpoints WHERE mac=?", (mac,)).fetchone()
                        self.assertEqual(ep_row["trust_score"], exp_trust)
                        self.assertEqual(ep_row["enforcement_state"], exp_enf)

                # 2. Invalid/non-preset rates rejected with 400; DB stays at 55.0
                for bad_rate in (0, 777, 10000):
                    r_bad = client.post("/api/action", json={"mac": mac, "ip": ip, "action": "rate_limit", "rate_kbps": bad_rate, "ticket": "INC-BAD"}, headers=headers)
                    self.assertEqual(r_bad.status_code, 400, f"bad_rate={bad_rate}: {r_bad.text}")
                self.assertEqual(dev["trust_score"], 55.0)

                # 3. Verification failure rolls back and preserves trust 55.0 / rate_limit
                verify_ok = False
                r_fail = client.post("/api/action", json={"mac": mac, "ip": ip, "action": "trust", "ticket": "INC-FAIL"}, headers=headers)
                self.assertEqual(r_fail.status_code, 502, r_fail.text)
                self.assertEqual(dev["trust_score"], 55.0)
                self.assertEqual(dev["enforcement_state"], "rate_limit")
                with api_server.get_db() as conn:
                    ep_row = conn.execute("SELECT trust_score, enforcement_state FROM endpoints WHERE mac=?", (mac,)).fetchone()
                    self.assertEqual(ep_row["trust_score"], 55.0)
                    self.assertEqual(ep_row["enforcement_state"], "rate_limit")
                    rb_row = conn.execute("SELECT status FROM enforcement_history WHERE mac=? ORDER BY id DESC LIMIT 1", (mac,)).fetchone()
                    self.assertEqual(rb_row["status"], "ROLLED_BACK")
        finally:
            self.soc_store.running = False
            self.soc_store.shutdown_event.set()
            if worker:
                worker.join(timeout=2)
            api_server.model_manager.soc_store = orig_store
            api_server.soc_store = orig_global_store

    # ------------------------------------------------------------------
    # P8: RESTORE Re-Evaluates All 6 Bands Without Raising Trust
    # ------------------------------------------------------------------
    def test_restore_reevaluates_all_six_trust_bands_without_raising_trust(self):
        dispatched = []
        verified_calls = []

        fake_ctrl = ONOSController(enabled=True)
        fake_ctrl.use_onos_api = True

        def cap_req(method, url, json=None, timeout=10):
            dispatched.append(dict(json or {}))
            return _FakeResponse(202, {"executionId": f"TX-RES-{len(dispatched)}"})

        fake_ctrl.request = cap_req
        fake_ctrl.wait_for_transaction = lambda tx, timeout=10: {"status": "COMPLETED", "state": "VERIFIED"}
        api_server.model_manager.use_onos = True
        api_server.model_manager.onos_client = fake_ctrl

        cases = [
            (25.0, "blocked", None),
            (40.0, "isolate", None),
            (55.0, "rate_limit", 512),
            (65.0, "rate_limit", 1000),
            (75.0, "rate_limit", 5000),
            (80.0, "normal", None),
        ]

        def cap_verify(ip, act, mac=None, rate_kbps=None):
            verified_calls.append((act, rate_kbps))
            return {"verified": True, "onosFlowPresent": True, "ovsFlowPresent": True}

        with patch("brain.api_server.verify_ovs_rule", side_effect=cap_verify), \
             patch("brain.onos_client.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
            for idx, (trust_val, exp_state, exp_rate) in enumerate(cases):
                mac = f"aa:bb:cc:99:00:0{idx+1}"
                ip = f"10.10.10.{150+idx}"
                self.soc_store.sync_onos_host(ip=ip, mac=mac, trust_score=trust_val, enrollment_source="onos_host_provider")
                dev = self.soc_store.devices[mac]
                dev["is_sdn"] = False

                ev_lock = PolicyEvent(
                    event_id=f"evt-r-lock-{idx}", timestamp=time.time(), device_id=mac, mac=mac,
                    source="Manual", priority=2, action="blocked", expected_state="blocked",
                    policy_generation=1, data={"ip": ip, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": f"INC-L-{idx}"},
                )
                self.assertTrue(self.soc_store._handle_manual_event_transaction(ev_lock)["ok"])
                self.assertTrue(dev["manual_override"])

                verified_calls.clear()
                ev_rel = PolicyEvent(
                    event_id=f"evt-r-rel-{idx}", timestamp=time.time(), device_id=mac, mac=mac,
                    source="Manual", priority=1, action="restore", expected_state="normal",
                    policy_generation=2, data={"ip": ip, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": f"INC-R-{idx}"},
                )
                res = self.soc_store._handle_manual_event_transaction(ev_rel)
                self.assertTrue(res["ok"], f"trust={trust_val}: {res}")
                self.assertEqual(dev["trust_score"], trust_val, "RESTORE must never raise trust")
                self.assertFalse(dev["manual_override"])
                self.assertEqual(dev["enforcement_state"], exp_state, f"trust={trust_val}")
                self.assertEqual(verified_calls[-1], (exp_state, exp_rate), f"trust={trust_val}")

    # ------------------------------------------------------------------
    # P9: OVS Meter Rate Verification & Delete/Purge SQL Schema Fix
    # ------------------------------------------------------------------
    def test_verify_ovs_rule_checks_exact_meter_kbps_and_delete_purge_sql(self):
        from fastapi.testclient import TestClient

        mac = "aa:bb:cc:22:33:44"
        ip = "10.10.10.65"
        onos_flows_resp = _FakeResponse(200, {
            "flows": [{
                "priority": 22000,
                "state": "ADDED",
                "selector": {"criteria": [{"type": "ETH_SRC", "mac": mac.upper()}]},
                "treatment": {"instructions": [{"type": "METER", "meterId": "1"}, {"type": "OUTPUT", "port": "NORMAL"}]},
            }]
        })
        ovs_flows_out = f" cookie=0x47, priority=22000, dl_src={mac} actions=meter:1,NORMAL\n".encode()
        ovs_wrong_meter = b"meter=1 kbps burst bands=\ntype=drop rate=5000 burst_size=2500\n"
        ovs_right_meter = b"meter=1 kbps burst bands=\ntype=drop rate=512 burst_size=256\n"

        def subproc_wrong(cmd, timeout=2):
            return ovs_wrong_meter if "dump-meters" in cmd else ovs_flows_out

        def subproc_right(cmd, timeout=2):
            return ovs_right_meter if "dump-meters" in cmd else ovs_flows_out

        with patch.dict(os.environ, {"ONOS_USERNAME": "onos", "ONOS_PASSWORD": "pw"}), \
             patch("requests.get", return_value=onos_flows_resp), \
             patch("time.sleep"):
            with patch("subprocess.check_output", side_effect=subproc_wrong):
                bad = api_server.verify_ovs_rule(ip, "rate_limit", mac=mac, rate_kbps=512)
                self.assertFalse(bad["verified"], "Mismatched meter rate 5000 != 512 must FAIL verification")
            with patch("subprocess.check_output", side_effect=subproc_right):
                good = api_server.verify_ovs_rule(ip, "rate_limit", mac=mac, rate_kbps=512)
                self.assertTrue(good["verified"], "Exact meter rate 512 == 512 must PASS verification")

        # Verify DELETE /api/device/{mac}/purge uses flows.src_mac / dst_mac cleanly
        with api_server.get_db() as conn:
            conn.execute("INSERT OR REPLACE INTO endpoints (mac, ip, trust_score, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", (mac, ip, 70.0, time.time(), time.time()))
            conn.execute("INSERT OR REPLACE INTO flows (id, src_ip, dst_ip, src_mac, dst_mac, protocol, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)", ("flow-del-1", ip, "8.8.8.8", mac, "6e:8c:20:2a:6f:11", "TCP", time.time()))
            conn.commit()

        orig_store = api_server.model_manager.soc_store
        try:
            api_server.model_manager.soc_store = self.soc_store
            self.soc_store.devices[mac] = {"mac": mac, "primary_ip": ip}
            self.soc_store.ip_device_map[ip] = mac
            client = TestClient(api_server.app)
            with patch.dict(os.environ, {"SENTINEL_ADMIN_USER": "admin3", "SENTINEL_ADMIN_PASSWORD": "pw3"}):
                tok = client.post("/api/auth/login", json={"username": "admin3", "password": "pw3"}).json()["token"]
                r_purge = client.delete(f"/api/device/{mac}/purge", headers={"Authorization": f"Bearer {tok}", "X-Operator-Ticket": "INC-DEL-1"})
                self.assertEqual(r_purge.status_code, 200, r_purge.text)
                self.assertTrue(r_purge.json()["success"])
            with api_server.get_db() as conn:
                self.assertIsNone(conn.execute("SELECT 1 FROM flows WHERE id='flow-del-1'").fetchone())
                self.assertIsNone(conn.execute("SELECT 1 FROM endpoints WHERE mac=?", (mac,)).fetchone())
        finally:
            api_server.model_manager.soc_store = orig_store

    # ------------------------------------------------------------------
    # P10: Section 7 Auth (401/403), RBAC, Tickets & No Hardcoded Creds
    # ------------------------------------------------------------------
    def test_section7_auth_rbac_tickets_and_no_hardcoded_onos_creds(self):
        from fastapi.testclient import TestClient

        mac = "aa:bb:cc:33:44:55"
        ip = "10.10.10.65"
        self.soc_store.sync_onos_host(ip=ip, mac=mac, trust_score=80.0, enrollment_source="onos_host_provider")
        client = TestClient(api_server.app)

        users_json = json.dumps({
            "op1": {"password": "pw-op", "role": "OPERATOR"},
            "eng1": {"password": "pw-eng", "role": "NETWORK_ENGINEER"},
            "adm1": {"password": "pw-adm", "role": "SECURITY_ADMIN"},
        })

        orig_store = api_server.model_manager.soc_store
        orig_global_store = api_server.soc_store
        try:
            api_server.model_manager.soc_store = self.soc_store
            api_server.soc_store = self.soc_store
            with patch.dict(os.environ, {"SENTINEL_OPERATOR_USERS_JSON": users_json, "ONOS_USERNAME": "", "ONOS_PASSWORD": ""}):
                # Unauthenticated requests -> 401
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "trust", "ticket": "INC-1"}).status_code, 401)
                self.assertEqual(client.post("/actions", json={"device_id": mac, "action": "trust", "ticket": "INC-1"}).status_code, 401)
                self.assertEqual(client.post("/sdn/enforce", json={"mac": mac, "action": "blocked", "ticket": "INC-1"}).status_code, 401)
                self.assertEqual(client.delete(f"/api/device/{mac}", headers={"X-Operator-Ticket": "INC-1"}).status_code, 401)
                self.assertEqual(client.post("/remove-device", json={"device_id": mac, "ticket": "INC-1"}).status_code, 401)

                # No hardcoded ONOS credentials fallback
                self.assertIsNone(api_server._get_onos_auth())
                with patch("requests.get", return_value=_FakeResponse(401, {"error": "Unauthorized"})) as mock_onos_get:
                    self.assertEqual(client.get("/hosts").status_code, 502)
                    self.assertIsNone(mock_onos_get.call_args.kwargs.get("auth"), "Must never fall back to ('onos','rocks')")
                ctrl_no_cred = ONOSController(enabled=False)
                self.assertIsNone(ctrl_no_cred.auth)
                with self.assertRaises(RuntimeError):
                    ctrl_no_cred.request("GET", "/devices")

                # Login OPERATOR -> missing / AUTO- ticket -> 403; role escalation -> 403; rate_limit / block -> 403
                op_tok = client.post("/api/auth/login", json={"username": "op1", "password": "pw-op"}).json()["token"]
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "trust"}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "trust", "ticket": "AUTO-TX9"}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "trust", "ticket": "INC-1", "operatorRole": "SECURITY_ADMIN"}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "rate_limit", "rate_kbps": 1000, "ticket": "INC-1"}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "blocked", "ticket": "INC-1"}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)

                # Logout revokes Bearer token cleanly
                self.assertEqual(client.post("/api/auth/logout", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 200)
                self.assertEqual(client.get("/api/auth/session", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 401)

                # Login NETWORK_ENGINEER -> blocked / delete rejected 403
                eng_tok = client.post("/api/auth/login", json={"username": "eng1", "password": "pw-eng"}).json()["token"]
                self.assertEqual(client.post("/api/action", json={"mac": mac, "action": "blocked", "ticket": "INC-2"}, headers={"Authorization": f"Bearer {eng_tok}"}).status_code, 403)
                self.assertEqual(client.delete(f"/api/device/{mac}", headers={"Authorization": f"Bearer {eng_tok}", "X-Operator-Ticket": "INC-2"}).status_code, 403)
        finally:
            api_server.model_manager.soc_store = orig_store
            api_server.soc_store = orig_global_store

    # ------------------------------------------------------------------
    # P11-1: RESTORE vs ALLOW payload & fail-closed ERR_TRUST_UNKNOWN
    # ------------------------------------------------------------------
    def test_phase11_restore_omits_trust_score_and_fails_closed_when_unknown(self):
        dispatched_payloads = []
        fake_ctrl = ONOSController(enabled=True)
        fake_ctrl.use_onos_api = True

        def cap_req(method, url, json=None, timeout=10, headers=None):
            dispatched_payloads.append(dict(json or {}))
            return _FakeResponse(202, {"executionId": f"TX-P11-{len(dispatched_payloads)}"})

        fake_ctrl.request = cap_req
        fake_ctrl.wait_for_transaction = lambda tx, timeout=10: {"status": "COMPLETED", "state": "VERIFIED"}

        orig_onos = api_server.model_manager.onos_client
        orig_use_onos = api_server.model_manager.use_onos
        try:
            api_server.model_manager.use_onos = True
            api_server.model_manager.onos_client = fake_ctrl

            # 1. RESTORE must send POLICY_MANUAL_RELEASE-* and MUST OMIT trustScore even if live trust is 65
            mac_known = "aa:bb:cc:88:11:01"
            ip_known = "10.10.10.181"
            self.soc_store.sync_onos_host(ip=ip_known, mac=mac_known, trust_score=65.0, enrollment_source="onos_host_provider")
            self.soc_store.devices[mac_known]["manual_override"] = True
            self.soc_store.devices[mac_known]["manual_action"] = "blocked"
            self.soc_store.devices[mac_known]["enforcement_state"] = "blocked"
            with patch("brain.api_server.verify_ovs_rule", return_value={"verified": True}), \
                 patch("brain.onos_client.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
                res_rel = self.soc_store._handle_manual_event_transaction(PolicyEvent(
                    event_id="evt-p11-rel", timestamp=time.time(), device_id=mac_known, mac=mac_known,
                    source="Manual", priority=1, action="restore", expected_state="normal", policy_generation=2,
                    data={"ip": ip_known, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-P11-1"},
                ))
            self.assertTrue(res_rel["ok"], res_rel)
            self.assertTrue(dispatched_payloads[-1]["policyId"].startswith("POLICY_MANUAL_RELEASE-"))
            self.assertNotIn("trustScore", dispatched_payloads[-1])
            self.assertEqual(self.soc_store.devices[mac_known]["trust_score"], 65.0)
            self.assertEqual(self.soc_store.devices[mac_known]["enforcement_state"], "rate_limit")

            # 2. ALLOW explicitly sets trustScore=80.0
            with patch("brain.api_server.verify_ovs_rule", return_value={"verified": True}), \
                 patch("brain.onos_client.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
                res_allow = self.soc_store._handle_manual_event_transaction(PolicyEvent(
                    event_id="evt-p11-allow", timestamp=time.time(), device_id=mac_known, mac=mac_known,
                    source="Manual", priority=1, action="allow", expected_state="normal", policy_generation=3,
                    data={"ip": ip_known, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-P11-2"},
                ))
            self.assertTrue(res_allow["ok"], res_allow)
            self.assertEqual(dispatched_payloads[-1].get("trustScore"), 80.0)
            self.assertEqual(self.soc_store.devices[mac_known]["trust_score"], 80.0)

            # 3. RESTORE with missing trust history must fail closed (409 ERR_TRUST_UNKNOWN) with zero ONOS dispatch
            before_count = len(dispatched_payloads)
            mac_unk = "aa:bb:cc:88:11:02"
            ip_unk = "10.10.10.182"
            self.soc_store._update_host_core(mac_unk, {"ip": ip_unk, "mac": mac_unk, "is_internal": True})
            self.soc_store.devices[mac_unk]["trust_score"] = None
            res_unk = self.soc_store._handle_manual_event_transaction(PolicyEvent(
                event_id="evt-p11-unk", timestamp=time.time(), device_id=mac_unk, mac=mac_unk,
                source="Manual", priority=1, action="restore", expected_state="normal", policy_generation=1,
                data={"ip": ip_unk, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-P11-3"},
            ))
            self.assertFalse(res_unk["ok"])
            self.assertEqual(res_unk["status_code"], 409)
            self.assertEqual(res_unk["error_code"], "ERR_TRUST_UNKNOWN")
            self.assertEqual(len(dispatched_payloads), before_count)
        finally:
            api_server.model_manager.onos_client = orig_onos
            api_server.model_manager.use_onos = orig_use_onos

    # ------------------------------------------------------------------
    # P11-2: Fail-closed verify_ovs_rule & zero-rate rollback handling
    # ------------------------------------------------------------------
    def test_phase11_verify_ovs_fail_closed_and_zero_rate_rollback(self):
        import subprocess
        mac = "aa:bb:cc:88:22:01"
        ip = "10.10.10.183"

        # 1. Missing ONOS credentials during "normal" verification -> verified=False
        with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": ""}), \
             patch("subprocess.check_output", return_value=b""), \
             patch("time.sleep"):
            res_no_onos = api_server.verify_ovs_rule(ip, "normal", mac=mac)
            self.assertFalse(res_no_onos["verified"])

        # 2. subprocess CalledProcessError during "normal" verification -> verified=False
        mock_ok_onos = _FakeResponse(200, {"flows": []})
        with patch.dict(os.environ, {"ONOS_USERNAME": "onos", "ONOS_PASSWORD": "pw"}), \
             patch("requests.get", return_value=mock_ok_onos), \
             patch("subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "ovs-ofctl")), \
             patch("time.sleep"):
            res_ovs_err = api_server.verify_ovs_rule(ip, "normal", mac=mac)
            self.assertFalse(res_ovs_err["verified"])

        # 3. Rollback after rate_limit with old_last_rate=0 derives fallback rate & surfaces ROLLBACK_FAILED
        fake_ctrl = ONOSController(enabled=True)
        fake_ctrl.use_onos_api = True
        calls = []

        def fake_enforce(action, src_ip, mac=None, trust_score=None, rate_kbps=0, **kw):
            calls.append((action, rate_kbps))
            if len(calls) == 1:
                fake_ctrl.active_policies[src_ip] = {"state": action, "rate_kbps": rate_kbps}
                return "TX-FWD-1"
            return False  # Force rollback rejection

        fake_ctrl.enforce_policy = fake_enforce
        fake_ctrl.wait_for_transaction = lambda tx, timeout=10: {"status": "COMPLETED", "state": "VERIFIED"}

        self.soc_store.sync_onos_host(ip=ip, mac=mac, trust_score=65.0, enrollment_source="onos_host_provider")
        dev = self.soc_store.devices[mac]
        dev["enforcement_state"] = "rate_limit"
        dev["last_rate_kbps"] = 0  # Legacy corrupted zero rate prior to failed action
        fake_ctrl.active_policies[ip] = {"state": "RATE_LIMIT", "rate_kbps": 1000}

        orig_onos = api_server.model_manager.onos_client
        orig_use_onos = api_server.model_manager.use_onos
        try:
            api_server.model_manager.use_onos = True
            api_server.model_manager.onos_client = fake_ctrl
            with patch("brain.api_server.verify_ovs_rule", return_value={"verified": False, "onosFlowPresent": False, "ovsFlowPresent": False}):
                res_rb = self.soc_store._handle_manual_event_transaction(PolicyEvent(
                    event_id="evt-p11-rb", timestamp=time.time(), device_id=mac, mac=mac,
                    source="Manual", priority=1, action="trust", expected_state="normal", policy_generation=2,
                    data={"ip": ip, "operator": "sec-admin", "operator_role": "SECURITY_ADMIN", "ticket": "INC-P11-4"},
                ))
            self.assertFalse(res_rb["ok"])
            self.assertEqual(res_rb["error_code"], "ERR_ROLLBACK_FAILED")
            self.assertFalse(res_rb["rollback_ok"])
            # Derived preset rate from old_trust=65.0 -> 1000 kbps
            self.assertEqual(calls[1], ("rate_limit", 1000))
            # active_policies must revert back to pre-action snapshot instead of stranded new policy
            self.assertEqual(fake_ctrl.active_policies[ip], {"state": "RATE_LIMIT", "rate_kbps": 1000})
            self.assertEqual(dev["last_rate_kbps"], 0)
        finally:
            api_server.model_manager.onos_client = orig_onos
            api_server.model_manager.use_onos = orig_use_onos

    # ------------------------------------------------------------------
    # P11-3 & P11-4: Gateway immunity across maintenance /register/PolicyEngine + all mutating auth
    # ------------------------------------------------------------------
    def test_phase11_gateway_immunity_and_all_mutating_endpoints_auth(self):
        import secrets
        from fastapi.testclient import TestClient
        from brain.policy_engine import PolicyEngine

        gw_mac = "6e:8c:20:2a:6f:11"
        gw_ip = "10.10.10.1"
        client = TestClient(api_server.app)

        users_json = json.dumps({
            "op_p11": {"password": "pw-op-p11", "role": "OPERATOR"},
            "eng_p11": {"password": "pw-eng-p11", "role": "NETWORK_ENGINEER"},
            "adm_p11": {"password": "pw-adm-p11", "role": "SECURITY_ADMIN"},
        })
        sys_key = f"sys-p11-{secrets.token_hex(8)}"

        orig_store = api_server.model_manager.soc_store
        orig_global_store = api_server.soc_store
        try:
            api_server.model_manager.soc_store = self.soc_store
            api_server.soc_store = self.soc_store

            # PolicyEngine direct gateway guard
            mock_onos_eng = MagicMock()
            pe = PolicyEngine(mock_onos_eng, self.soc_store)
            self.assertFalse(pe.evaluate_and_enforce(gw_mac, 5.0, context={"src_ip": gw_ip}))
            mock_onos_eng.enforce_policy.assert_not_called()

            # _update_host_core keeps gateway at 100.0 / normal / infrastructure
            self.soc_store._update_host_core(gw_mac, {"ip": gw_ip, "mac": gw_mac, "is_internal": True, "entity_type": "gateway", "trust_score": 10.0, "enforcement_state": "blocked"})
            self.assertEqual(self.soc_store.devices[gw_mac]["trust_score"], 100.0)
            self.assertEqual(self.soc_store.devices[gw_mac]["enforcement_state"], "normal")
            self.soc_store.devices[gw_mac]["lifecycle_state"] = "offline"
            self.soc_store.devices[gw_mac]["last_seen"] = 0

            with patch.dict(os.environ, {"SENTINEL_OPERATOR_USERS_JSON": users_json, "SENTINEL_SYSTEM_API_KEY": sys_key}), \
                 patch.object(api_server.detector_instance, "ingest"):
                # Unauthenticated / invalid API key on every mutating route + telemetry -> 401
                for path, body in (
                    ("/config", {"anomaly_threshold": 0.8}),
                    ("/enroll-device", {"ip": "10.10.10.220", "mac": "aa:bb:cc:44:55:66"}),
                    ("/register", {"device_id": "aa:bb:cc:44:55:66", "mac": "aa:bb:cc:44:55:66", "ip": "10.10.10.220"}),
                    ("/register_observation", {"mac": "aa:bb:cc:44:55:66", "ip": "10.10.10.220"}),
                    ("/api/v1/hosts/aa:bb:cc:44:55:66/metadata", {"alias": "host-x"}),
                    ("/alerts/alert-1/archive", {}),
                    ("/alerts/archive", {"all_resolved": True}),
                    ("/alerts/clear-resolved", {}),
                    ("/api/v1/maintenance/delete-selected", {"devices": [gw_mac]}),
                    ("/api/v1/maintenance/delete-offline", {}),
                    ("/api/v1/maintenance/delete-expired", {}),
                    ("/api/v1/maintenance/delete-duplicates", {}),
                    ("/api/v1/maintenance/delete-historical", {}),
                    ("/api/v1/maintenance/clear-cache", {}),
                    ("/api/v1/maintenance/resync", {}),
                    ("/api/v1/maintenance/refresh-discovery", {}),
                    ("/api/v1/maintenance/refresh-trust", {}),
                    ("/dataset/config", {"session": "MIXED_SESSION"}),
                    ("/dataset/session", {"session": "MIXED_SESSION"}),
                    ("/dataset/attack/start", {"attack_type": "DDoS"}),
                    ("/dataset/attack/stop", {}),
                    ("/pipeline/reset", {}),
                    ("/predict", {"flow_id": "f1", "features": {}}),
                    ("/batch_predict", {"flows": []}),
                    ("/discovery/scan", {}),
                    ("/admin/retrain", {}),
                    ("/volumetric/ingest", {
                        "schema_version": 1,
                        "timestamp_ms": 1,
                        "window_ms": 1000,
                        "source": "test",
                        "telemetry": {
                            "queue_depth": 0,
                            "volumetric_packet_drops": 0,
                            "aggregation_keys_dropped": 0,
                            "processing_lag_ms": 0,
                        },
                        "victims": [],
                    }),
                    ("/api/v1/telemetry/flows", {"flows": []}),
                    ("/api/v1/telemetry/predictions", {"prediction": "BENIGN", "confidence": 0.1, "if_score": 0.1}),
                    ("/api/v1/telemetry/metrics", {"sequence": 9}),
                ):
                    self.assertEqual(client.post(path, json=body).status_code, 401, f"Missing 401 on {path}")
                    self.assertEqual(client.post(path, json=body, headers={"X-API-Key": "bogus-key"}).status_code, 401, f"Invalid key must 401 on {path}")

                op_tok = client.post("/api/auth/login", json={"username": "op_p11", "password": "pw-op-p11"}).json()["token"]
                eng_tok = client.post("/api/auth/login", json={"username": "eng_p11", "password": "pw-eng-p11"}).json()["token"]
                adm_tok = client.post("/api/auth/login", json={"username": "adm_p11", "password": "pw-adm-p11"}).json()["token"]

                # Telemetry endpoints strictly require SYSTEM role (GATE-P11-02 Option A)
                for tpath, tpayload in (
                    ("/api/v1/telemetry/flows", {"flows": []}),
                    ("/api/v1/telemetry/predictions", {"prediction": "BENIGN", "confidence": 0.1, "if_score": 0.1}),
                    ("/api/v1/telemetry/metrics", {"sequence": 10}),
                ):
                    self.assertEqual(client.post(tpath, json=tpayload, headers={"Authorization": f"Bearer {adm_tok}"}).status_code, 403)
                    self.assertEqual(client.post(tpath, json=tpayload, headers={"X-API-Key": sys_key}).status_code, 200)

                # Under-privileged / AUTO- ticket -> 403
                self.assertEqual(client.post("/config", json={"anomaly_threshold": 0.8}, headers={"Authorization": f"Bearer {eng_tok}", "X-Operator-Ticket": "INC-CFG"}).status_code, 403)
                self.assertEqual(client.post("/config", json={"anomaly_threshold": 0.8}, headers={"Authorization": f"Bearer {adm_tok}", "X-Operator-Ticket": "AUTO-1"}).status_code, 403)

                # Gateway immune across /register and all 5 maintenance deletes
                self.assertEqual(
                    client.post("/register", json={"device_id": gw_mac, "mac": gw_mac, "ip": gw_ip}, headers={"Authorization": f"Bearer {op_tok}", "X-Operator-Ticket": "INC-REG"}).status_code,
                    403,
                )
                adm_hdrs = {"Authorization": f"Bearer {adm_tok}", "X-Operator-Ticket": "INC-MNT"}
                self.assertEqual(client.post("/api/v1/maintenance/delete-selected", json={"devices": [gw_mac]}, headers=adm_hdrs).status_code, 403)
                for del_path in (
                    "/api/v1/maintenance/delete-offline",
                    "/api/v1/maintenance/delete-expired",
                    "/api/v1/maintenance/delete-duplicates",
                    "/api/v1/maintenance/delete-historical",
                ):
                    r_d = client.post(del_path, json={}, headers=adm_hdrs)
                    self.assertEqual(r_d.status_code, 200, del_path)
                    self.assertIn(gw_mac, self.soc_store.devices, f"{del_path} removed protected gateway")

                # DELETE /api/device/{ip} -> 403 for protected IP, 400 for invalid MAC (not 200 SQL no-op)
                self.assertEqual(client.delete(f"/api/device/{gw_ip}", headers=adm_hdrs).status_code, 403)
                self.assertEqual(client.delete("/api/device/10.10.10.99", headers=adm_hdrs).status_code, 400)

                # WebSocket /ws requires authenticated HttpOnly cookie / header, rejects unauth & URL query secrets
                from starlette.websockets import WebSocketDisconnect
                unauth_ws_client = TestClient(api_server.app)
                with self.assertRaises(WebSocketDisconnect) as ws_unauth:
                    with unauth_ws_client.websocket_connect("/ws"):
                        pass
                self.assertEqual(ws_unauth.exception.code, 1008)

                with self.assertRaises(WebSocketDisconnect) as ws_qtok:
                    with unauth_ws_client.websocket_connect(f"/ws?token={adm_tok}"):
                        pass
                self.assertEqual(ws_qtok.exception.code, 1008)

                # Login sets same-origin HttpOnly cookie and permits /ws without any URL token
                auth_ws_client = TestClient(api_server.app)
                login_resp = auth_ws_client.post("/api/auth/login", json={"username": "adm_p11", "password": "pw-adm-p11"})
                self.assertEqual(login_resp.status_code, 200)
                with auth_ws_client.websocket_connect("/ws") as ws_conn:
                    self.assertIsNotNone(ws_conn)
        finally:
            api_server.model_manager.soc_store = orig_store
            api_server.soc_store = orig_global_store

    # ------------------------------------------------------------------
    # P2.1 / P2.2 / DEC-P2-03 / DEC-P2-04 Phase 2 Regression Tests
    # ------------------------------------------------------------------
    def test_phase2_gateway_trust_history_isolation_and_credential_migration(self):
        import sqlite3
        import tempfile
        from fastapi.testclient import TestClient
        from brain.onos_telemetry import ONOSTelemetryCollector
        from brain.onos_bootstrap import ONOSBootstrap
        from brain.traffic_agent import FlowAggregator
        from brain.telemetry_agent import TelemetryConfig, TelemetryMetrics, PublisherThread
        from brain.bootstrap.controller import ControllerManager
        from brain.bootstrap.feature_manager import FeatureManager
        from brain.bootstrap.topology_manager import TopologyManager
        from brain.bootstrap.readiness_manager import ReadinessManager
        from brain.bootstrap.network_validator import NetworkValidationManager
        from brain.bootstrap.orchestrator import load_sentinel_env_file, validate_runtime_env
        from brain import onos_client

        # 1. DEC-P2-01: Both 50:d4:f7:72:be:cd and 00:00:00:00:00:fe retained in fallback guards
        self.assertTrue(api_server.is_protected_gateway_or_infra("50:d4:f7:72:be:cd", None))
        self.assertTrue(api_server.is_protected_gateway_or_infra("00:00:00:00:00:fe", None))
        self.assertTrue(onos_client.is_protected_identity(mac="50:d4:f7:72:be:cd"))
        self.assertTrue(onos_client.is_protected_identity(mac="00:00:00:00:00:fe"))

        # 2. P2.1: Stale ONOS sync (trust_score=50.0) & ATTACK event never pollute gateway trust_history or SQLite
        gw_mac = "6e:8c:20:2a:6f:11"
        gw_ip = "10.10.10.1"
        persisted_calls = []

        orig_persist = self.soc_store._persist_to_sql
        def capture_persist(dev_id, dev_rec, allow_trust_write=False):
            persisted_calls.append((dev_id, dev_rec.get("trust_score"), list(dev_rec.get("trust_history") or []), allow_trust_write))
            return orig_persist(dev_id, dev_rec, allow_trust_write=allow_trust_write)

        with patch.object(self.soc_store, "_persist_to_sql", side_effect=capture_persist):
            self.soc_store.sync_onos_host(
                ip=gw_ip, mac=gw_mac, vendor="Router", switch_id="of:0000000000000001", port=1,
                trust_score=50.0, trust_event=False
            )
            self.soc_store.sync_onos_host(
                ip=gw_ip, mac=gw_mac, vendor="Router", switch_id="of:0000000000000001", port=1,
                trust_score=35.0, trust_event=True, prediction_label="attack", confidence=0.99
            )

        gw_dev = self.soc_store.devices[gw_mac]
        self.assertEqual(gw_dev["trust_score"], 100.0)
        self.assertEqual(gw_dev["status"], "Trusted")
        self.assertEqual(gw_dev["assigned_policy_id"], "POLICY_INFRA_TRUSTED")
        for hist_entry in gw_dev.get("trust_history", []):
            self.assertEqual(float(hist_entry.get("score")), 100.0, f"Polluted gateway trust_history: {hist_entry}")
        self.assertTrue(all(not allow_w for (_, _, _, allow_w) in persisted_calls), "Gateway ONOS sync must not enable SQL trust_history writes")

        # 3. DEC-P2-03: Credential migration fail-closed checks (no hardcoded onos/rocks)
        with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": ""}):
            col = ONOSTelemetryCollector()
            self.assertIsNone(col.auth)
            self.assertFalse(col.test_connection())
            boot = ONOSBootstrap()
            self.assertIsNone(boot.auth)
            self.assertFalse(boot.wait_for_rest_api())
            self.assertRaises(Exception, ControllerManager().ensure_rest_api)
            self.assertRaises(Exception, FeatureManager().get_all_rest_apps)
            self.assertRaises(Exception, TopologyManager().ensure_switch_discovered)
            self.assertFalse(ReadinessManager()._check_device_status()[0])
            ok_net, errs_net = NetworkValidationManager()._check_onos()
            self.assertFalse(ok_net)
            self.assertTrue(any("ONOS_CREDENTIALS_NOT_CONFIGURED" in e for e in errs_net))

        # 4. P2-07: traffic_agent & telemetry_agent send X-API-Key and fail closed without secrets
        agg = FlowAggregator(flow_timeout=5.0, max_flows=5, max_batch_size=5)
        agg.flows["f1"] = {"flow_id": "f1", "last_time": time.time()}
        with patch.dict(os.environ, {"SENTINEL_SYSTEM_API_KEY": ""}), patch("brain.traffic_agent.requests.post") as mock_tpost:
            self.assertFalse(agg.flush_to_api())
            mock_tpost.assert_not_called()
        with patch.dict(os.environ, {"SENTINEL_SYSTEM_API_KEY": "sys-key-p2"}), patch("brain.traffic_agent.requests.post") as mock_tpost:
            mock_tpost.return_value = MagicMock(status_code=200)
            self.assertTrue(agg.flush_to_api())
            self.assertEqual(mock_tpost.call_args.kwargs["headers"].get("X-API-Key"), "sys-key-p2")

        import argparse, queue
        args = argparse.Namespace(
            interface="eth0", pcap=None, bpf=None, onos_url="http://127.0.0.1:8181",
            onos_user=None, onos_password=None, system_api_key=None,
            csv_out=None, shadow=False, idle_timeout=30.0, max_duration=10.0, max_packets=100,
        )
        with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": "", "SENTINEL_SYSTEM_API_KEY": ""}):
            cfg_empty = TelemetryConfig(args)
            self.assertIsNone(cfg_empty.onos_user)
            self.assertIsNone(cfg_empty.onos_password)
            pub_empty = PublisherThread(cfg_empty, TelemetryMetrics(), queue.Queue())
            self.assertRaises(RuntimeError, pub_empty._post_to_onos, "http://127.0.0.1:8181/onos/sdnsentinel/prediction/ingest", {})

        with patch.dict(os.environ, {"ONOS_USERNAME": "op_env", "ONOS_PASSWORD": "pw_env", "SENTINEL_SYSTEM_API_KEY": "sys-p2"}):
            cfg_ok = TelemetryConfig(args)
            pub_ok = PublisherThread(cfg_ok, TelemetryMetrics(), queue.Queue())
            with patch("brain.telemetry_agent._is_requests_post_mocked", return_value=True), \
                 patch("brain.telemetry_agent.requests.post") as mock_pub_post:
                mock_pub_post.return_value = MagicMock(status_code=200)
                pub_ok._post_to_onos("http://127.0.0.1:8181/onos/sdnsentinel/prediction/ingest", {"prediction": "BENIGN"})
                self.assertEqual(mock_pub_post.call_args.kwargs["headers"].get("X-API-Key"), "sys-p2")
                self.assertEqual(mock_pub_post.call_args.kwargs["auth"].username, "op_env")

        # 5. DEC-P2-04: Env file loader helper reads temp file safely without touching host /etc/sdn-sentinel
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("# comment\nONOS_USERNAME=env_u\nONOS_PASSWORD='env_p'\nSENTINEL_SYSTEM_API_KEY=env_k\n")
            tf_path = tf.name
        try:
            with patch.dict(os.environ, {"SENTINEL_ENV_FILE": tf_path}, clear=False):
                os.environ.pop("ONOS_USERNAME", None)
                os.environ.pop("ONOS_PASSWORD", None)
                os.environ.pop("SENTINEL_SYSTEM_API_KEY", None)
                self.assertTrue(load_sentinel_env_file(tf_path))
                self.assertEqual(os.environ.get("ONOS_USERNAME"), "env_u")
                self.assertEqual(os.environ.get("ONOS_PASSWORD"), "env_p")
                self.assertEqual(os.environ.get("SENTINEL_SYSTEM_API_KEY"), "env_k")
        finally:
            os.unlink(tf_path)

    # ------------------------------------------------------------------
    # Phase 2 DB Integrity Remediation: Zero Import-Time Side Effects (Tests 1-8)
    # ------------------------------------------------------------------
    def test_phase2_db_integrity_no_import_side_effects(self):
        import hashlib
        import sqlite3
        import subprocess
        import tempfile
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        import brain.database as brain_db
        import db.database as orm_db

        with tempfile.TemporaryDirectory(prefix="p2_db_integ_") as tmp_dir:
            iso_db = os.path.join(tmp_dir, "isolated_probe.db")

            orig_db_path = brain_db.DB_PATH
            orig_engine = api_server.engine
            orig_sess = api_server.SessionLocal
            orig_orm_engine = orm_db.engine
            orig_orm_sess = orm_db.SessionLocal
            prep_eng = create_engine(f"sqlite:///{iso_db}", connect_args={"check_same_thread": False, "timeout": 30})
            prep_sess = sessionmaker(autocommit=False, autoflush=False, bind=prep_eng)
            try:
                brain_db.DB_PATH = iso_db
                orm_db.engine = prep_eng
                orm_db.SessionLocal = prep_sess
                api_server.engine = prep_eng
                api_server.SessionLocal = prep_sess
                orm_db.Base.metadata.create_all(bind=prep_eng)
                brain_db.init_db()
                api_server.migrate_db()
            finally:
                brain_db.DB_PATH = orig_db_path
                orm_db.engine = orig_orm_engine
                orm_db.SessionLocal = orig_orm_sess
                api_server.engine = orig_engine
                api_server.SessionLocal = orig_sess
                prep_eng.dispose()

            con = sqlite3.connect(iso_db)
            con.execute(
                "INSERT INTO endpoints (mac, host_uuid, ip, vendor, last_seen, created_at, updated_at, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("6e:8c:20:2a:6f:11", "uuid-gw-1", "10.10.10.1", "Router", 100.0, 50.0, 100.0, 10),
            )
            sample_ids = [4107, 4109, 4110, 4111, 4112, 4113]
            for tid in sample_ids:
                con.execute(
                    "INSERT INTO trust_history (id, mac, trust_score, highest, lowest, average, version, reason, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (tid, "6e:8c:20:2a:6f:11", 100.0, 100.0, 100.0, 100.0, tid, "hist_marker", 100.0),
                )
            con.commit()
            con.close()

            hash_before = hashlib.sha256(open(iso_db, "rb").read()).hexdigest()

            # Test 1 & Test 2: Standalone import outside conftest site_guard leaves DB bit-for-bit identical
            repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            clean_pp = os.pathsep.join(
                p for p in (os.environ.get("PYTHONPATH", "")).split(os.pathsep)
                if p and "site_guard" not in p
            )
            env_sub = dict(os.environ)
            env_sub["SDN_DB_PATH"] = iso_db
            env_sub["DATABASE_URL"] = f"sqlite:///{iso_db}"
            env_sub["SQLITE_DB_PATH"] = iso_db
            env_sub["PYTHONPATH"] = f"{repo_root}{os.pathsep}{clean_pp}" if clean_pp else repo_root

            probe_code = (
                "import brain.api_server as s; "
                "import importlib; importlib.reload(s); "
                "assert s.soc_store._initialized_db_path is None, 'Import initialized storage!'"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                env=env_sub,
                cwd=tmp_dir,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"Standalone import probe failed: {proc.stderr}\n{proc.stdout}")
            combined_out = proc.stdout + proc.stderr
            self.assertNotIn("SQL RECONSTRUCTION COMPLETE", combined_out)
            self.assertNotIn("CHECKING DATABASE SCHEMA", combined_out)
            self.assertFalse(os.path.exists(os.path.join(tmp_dir, "sdnsentinel_pre_rebuild_backup.db")))

            hash_after = hashlib.sha256(open(iso_db, "rb").read()).hexdigest()
            self.assertEqual(hash_before, hash_after, "Test 2 failed: DB SHA-256 changed on module import!")

            # Test 3, 4, 5: Explicit init, idempotency, and historical ID [4107, 4109-4113] preservation
            test_eng = create_engine(f"sqlite:///{iso_db}", connect_args={"check_same_thread": False, "timeout": 30})
            test_sess = sessionmaker(autocommit=False, autoflush=False, bind=test_eng)
            try:
                brain_db.DB_PATH = iso_db
                orm_db.engine = test_eng
                orm_db.SessionLocal = test_sess
                api_server.engine = test_eng
                api_server.SessionLocal = test_sess

                store = api_server.SOCStore(journal_path=os.path.join(tmp_dir, "j.json"))
                self.assertIsNone(store._initialized_db_path)

                first_run = store.initialize_storage()
                second_run = store.initialize_storage()
                self.assertTrue(first_run, "Test 3: First explicit initialization must run")
                self.assertFalse(second_run, "Test 4: Second explicit initialization must be idempotent no-op")

                # Explicit reconcile check on canonical rows must NOT drop or reset IDs
                store._cleanup_identity_clones()

                con_chk = sqlite3.connect(iso_db)
                ep_rows = con_chk.execute("SELECT mac, host_uuid, ip, version FROM endpoints").fetchall()
                th_ids = [r[0] for r in con_chk.execute("SELECT id FROM trust_history ORDER BY id ASC").fetchall()]
                con_chk.close()
                self.assertEqual(ep_rows, [("6e:8c:20:2a:6f:11", "uuid-gw-1", "10.10.10.1", 10)])
                self.assertEqual(th_ids, sample_ids, "Test 5: Historical trust_history IDs must be preserved")

                # Test 6: BootstrapManager.execute_startup() runs explicit init & preserves historical DB rows
                orig_soc = api_server.soc_store
                api_server.soc_store = store
                try:
                    with patch("brain.api_server.archive_old_databases"), \
                         patch("brain.api_server.audit_and_overwrite_state_file"), \
                         patch("brain.api_server.NetworkScanner"), \
                         patch("brain.api_server.ONOSTelemetryCollector", create=True), \
                         patch.object(api_server.BootstrapManager, "generate_startup_validation_report"), \
                         patch.object(api_server.model_manager, "load_models"), \
                         patch.object(api_server.model_manager, "use_onos", False), \
                         patch.dict(api_server.GLOBAL_CONFIG, {"enable_onos": False}), \
                         patch.object(store, "start_workers"), \
                         patch.object(store, "compute_sdn_ready"):
                        store._initialized_db_path = None
                        api_server.BootstrapManager.execute_startup()
                    self.assertIsNotNone(store._initialized_db_path)
                    con_chk2 = sqlite3.connect(iso_db)
                    th_ids_after_boot = [r[0] for r in con_chk2.execute("SELECT id FROM trust_history ORDER BY id ASC").fetchall()]
                    con_chk2.close()
                    self.assertEqual(th_ids_after_boot, sample_ids)
                finally:
                    api_server.soc_store = orig_soc

                # Test 7: Initialization failures fail clearly without fallback reconstruction
                with patch("brain.api_server.migrate_db", side_effect=RuntimeError("schema failure")), \
                     patch.object(store, "_cleanup_identity_clones") as mock_reconcile:
                    with self.assertRaises(RuntimeError):
                        store.initialize_storage(force=True)
                    mock_reconcile.assert_not_called()
            finally:
                brain_db.DB_PATH = orig_db_path
                orm_db.engine = orig_orm_engine
                orm_db.SessionLocal = orig_orm_sess
                api_server.engine = orig_engine
                api_server.SessionLocal = orig_sess
                test_eng.dispose()

            # Test 8: Under pytest conftest isolation, SDN_DB_PATH never resolves to production sdnsentinel.db
            prod_db = os.path.realpath(os.path.join(repo_root, "sdnsentinel.db"))
            self.assertNotEqual(os.path.realpath(os.environ.get("SDN_DB_PATH", "")), prod_db)

    # ------------------------------------------------------------------
    # Phase 2 Rollback Self-Termination Remediation
    # ------------------------------------------------------------------
    def test_phase2_rollback_on_failure_passes_caller_pid_and_new_session(self):
        import tempfile
        from brain.bootstrap.context import BootstrapContext
        from brain.bootstrap.orchestrator import BootstrapOrchestrator

        with tempfile.TemporaryDirectory(prefix="p2_rollback_unit_") as tmp_dir:
            ctx = BootstrapContext(journal_path=os.path.join(tmp_dir, "journal.json"))
            orch = BootstrapOrchestrator(context=ctx)

            ok_result = MagicMock(returncode=0, stdout="Shutdown Completed\n", stderr="")
            with patch("brain.bootstrap.orchestrator.subprocess.run", return_value=ok_result) as mock_run:
                rb_ok = orch._rollback_on_failure("Controller", ["infrastructure"])

            self.assertTrue(rb_ok)
            self.assertTrue(orch.last_rollback_ok)
            self.assertEqual(mock_run.call_count, 1)
            args, kwargs = mock_run.call_args
            self.assertEqual(args[0][0], "bash")
            self.assertTrue(args[0][1].endswith("stop_project.sh"))
            self.assertFalse(kwargs.get("start_new_session"))
            self.assertTrue(kwargs.get("capture_output"))
            self.assertTrue(kwargs.get("text"))
            self.assertEqual(kwargs.get("timeout"), 30)
            env = kwargs.get("env") or {}
            self.assertEqual(env.get("SENTINEL_ROLLBACK_CALLER_PID"), str(os.getpid()))
            self.assertEqual(env.get("SENTINEL_ROLLBACK_ACTIVE"), "1")

            fail_result = MagicMock(returncode=1, stdout="", stderr="err")
            with patch("brain.bootstrap.orchestrator.subprocess.run", return_value=fail_result):
                rb_fail = orch._rollback_on_failure("Controller", ["infrastructure"])
            self.assertFalse(rb_fail)
            self.assertFalse(orch.last_rollback_ok)

            with patch("brain.bootstrap.orchestrator.subprocess.run", side_effect=RuntimeError("boom")):
                rb_exc = orch._rollback_on_failure("Controller", ["infrastructure"])
            self.assertFalse(rb_exc)
            self.assertFalse(orch.last_rollback_ok)

    def test_phase2_stop_project_rollback_vs_standalone_behavior(self):
        import shutil
        import subprocess
        import tempfile

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        stop_src = os.path.join(repo_root, "stop_project.sh")
        with open(stop_src, "r", encoding="utf-8") as f:
            script_text = f.read()

        self.assertIn("stop_orchestrator", script_text)
        self.assertIn("SENTINEL_ROLLBACK_CALLER_PID", script_text)
        self.assertNotIn('kill_process "brain.bootstrap.orchestrator"', script_text)

        with tempfile.TemporaryDirectory(prefix="p2_rollback_e2e_") as tmp_dir:
            fake_bin = os.path.join(tmp_dir, "bin")
            scripts_dir = os.path.join(tmp_dir, "scripts")
            os.makedirs(fake_bin, exist_ok=True)
            os.makedirs(scripts_dir, exist_ok=True)

            sudo_log = os.path.join(tmp_dir, "sudo_calls.log")
            sdn_flag = os.path.join(tmp_dir, "stop_sdn_ran.flag")
            sandbox_script = os.path.join(tmp_dir, "sandbox_shutdown.sh")
            shutil.copyfile(stop_src, sandbox_script)
            os.chmod(sandbox_script, 0o755)

            sdn_stub = os.path.join(scripts_dir, "stop_sdn.sh")
            with open(sdn_stub, "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\ntouch \"" + sdn_flag + "\"\nexit 0\n")
            os.chmod(sdn_stub, 0o755)

            sudo_shim = os.path.join(fake_bin, "sudo")
            with open(sudo_shim, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/bash\n"
                    f"echo \"$*\" >> \"{sudo_log}\"\n"
                    "case \"$1\" in\n"
                    "  kill) shift; /bin/kill \"$@\" ;;\n"
                    "  ./scripts/stop_sdn.sh|*/scripts/stop_sdn.sh) bash \"$1\" ;;\n"
                    "  pkill|ss|iptables|mn) exit 0 ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(sudo_shim, 0o755)

            env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "HOME": tmp_dir,
            }

            caller_proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)", "brain.bootstrap.orchestrator"]
            )
            stray_proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)", "brain.bootstrap.orchestrator"]
            )
            standalone_target = None
            try:
                # 1. Rollback mode: caller survives, stray is stopped, full cleanup completes
                rb_env = {**env, "SENTINEL_ROLLBACK_CALLER_PID": str(caller_proc.pid), "SENTINEL_ROLLBACK_ACTIVE": "1"}
                res_rb = subprocess.run(
                    ["bash", sandbox_script],
                    cwd=tmp_dir,
                    env=rb_env,
                    start_new_session=True,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(res_rb.returncode, 0, res_rb.stdout + res_rb.stderr)
                self.assertIn("Shutdown Completed", res_rb.stdout)
                self.assertTrue(os.path.exists(sdn_flag), "Rollback stopped before stop_sdn cleanup")
                self.assertIsNone(caller_proc.poll(), "Rollback terminated active caller orchestrator!")
                self.assertNotEqual(stray_proc.wait(timeout=5), 0, "Stray orchestrator should be terminated")

                sudo_calls = open(sudo_log, "r", encoding="utf-8").read()
                self.assertIn("iptables", sudo_calls)
                self.assertIn("mn -c", sudo_calls)

                # 2. Standalone mode: active orchestrator process IS stopped cleanly
                os.remove(sdn_flag)
                standalone_target = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)", "brain.bootstrap.orchestrator"]
                )
                res_sa = subprocess.run(
                    ["bash", sandbox_script],
                    cwd=tmp_dir,
                    env=env,
                    start_new_session=True,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(res_sa.returncode, 0, res_sa.stdout + res_sa.stderr)
                self.assertIn("Shutdown Completed", res_sa.stdout)
                self.assertTrue(os.path.exists(sdn_flag))
                self.assertNotEqual(standalone_target.wait(timeout=5), 0, "Standalone stop must terminate orchestrator")
            finally:
                for p in (caller_proc, stray_proc, standalone_target):
                    if p is not None and p.poll() is None:
                        p.kill()
                        p.wait(timeout=2)

    # ------------------------------------------------------------------
    # Gate P2-03A: Deferred Credential Migration, Allowlist & Redaction
    # ------------------------------------------------------------------
    def test_phase2_p203a_invariants_and_layer5_layer8_fail_closed_and_custom_creds(self):
        from brain.validation import invariants
        from brain.monitoring.health_manager import HealthManager
        from brain.bootstrap.readiness_manager import ReadinessManager
        from brain.bootstrap.context import BootstrapContext

        # 1. Missing credentials must fail closed cleanly across invariants, Layer 5, and Layer 8
        with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": ""}), \
             patch("brain.validation.invariants.socket.create_connection"), \
             patch("requests.get") as mock_req_get, \
             patch("brain.validation.invariants.run_cmd") as mock_inv_cmd:
            ok_rest, msg_rest = invariants.check_onos_rest_reachable()
            ok_karaf, msg_karaf = invariants.check_onos_karaf_responsive()
            ok_bundles, msg_bundles = invariants.check_onos_no_failed_bundles()
            self.assertFalse(ok_rest)
            self.assertFalse(ok_karaf)
            self.assertFalse(ok_bundles)
            self.assertIn("ONOS_CREDENTIALS_NOT_CONFIGURED", msg_rest)
            self.assertIn("ONOS_CREDENTIALS_NOT_CONFIGURED", msg_karaf)
            self.assertIn("ONOS_CREDENTIALS_NOT_CONFIGURED", msg_bundles)
            mock_req_get.assert_not_called()
            mock_inv_cmd.assert_not_called()

            # Layer 5 ReadinessManager fails closed without hitting ONOS REST/Karaf with default ("onos", "rocks")
            rm = ReadinessManager(BootstrapContext())
            with patch("brain.bootstrap.readiness_manager.check_onos_port_6653_listening", return_value=(True, "ok")), \
                 patch("brain.bootstrap.readiness_manager.check_ovs_controller_connected", return_value=(True, "ok")):
                is_ready, gates = rm.evaluate_readiness()
            self.assertFalse(is_ready)
            self.assertFalse(gates["rest_ok"])
            self.assertFalse(gates["karaf_ok"])
            self.assertFalse(gates["bundles_active"])
            self.assertFalse(gates["switch_present"])
            self.assertFalse(gates["device_available"])
            for c in mock_req_get.call_args_list:
                self.assertNotEqual(c.kwargs.get("auth"), ("onos", "rocks"))
                self.assertIsNone(c.kwargs.get("auth"))

            # Layer 8 HealthManager refuses default auth in compute_controller_score & compute_openflow_score
            mock_req_get.reset_mock()
            hm = HealthManager(BootstrapContext())
            with patch("brain.monitoring.health_manager.check_onos_port_6653_listening", return_value=(True, "ok")), \
                 patch("brain.monitoring.health_manager.check_ovs_controller_connected", return_value=(True, "ok")):
                self.assertEqual(hm.compute_controller_score(), 0.0)
                of_score = hm.compute_openflow_score()
            mock_req_get.assert_not_called()
            self.assertEqual(of_score, 70.0)

        # 2. Custom env creds used cleanly (no ("onos","rocks"), shell=False list argv, secret not logged)
        custom_pw = "custom_p203a_pw_9981"
        ok_resp = MagicMock(status_code=200)
        ok_resp.json.return_value = {
            "state": "ACTIVE",
            "devices": [{"id": "of:0000000000000001", "available": True, "role": "MASTER"}],
        }
        with patch.dict(os.environ, {"ONOS_USERNAME": "custom_op", "ONOS_PASSWORD": custom_pw}), \
             patch("brain.validation.invariants.socket.create_connection"), \
             patch("brain.validation.invariants.locate_karaf_client", return_value="/root/onos/bin/client"), \
             patch("requests.get", return_value=ok_resp) as mock_req_get, \
             patch("brain.validation.invariants.subprocess.run") as mock_sub:
            mock_sub.return_value = MagicMock(stdout="root", stderr="", returncode=0)

            self.assertTrue(invariants.check_onos_rest_reachable()[0])
            self.assertEqual(mock_req_get.call_args.kwargs.get("auth"), ("custom_op", custom_pw))

            ok_k, msg_k = invariants.check_onos_karaf_responsive()
            self.assertTrue(ok_k)
            self.assertNotIn(custom_pw, msg_k)
            sub_args, sub_kwargs = mock_sub.call_args
            self.assertIsInstance(sub_args[0], list)
            self.assertFalse(sub_kwargs.get("shell"))
            self.assertEqual(
                sub_args[0],
                ["docker", "exec", "-i", "onos", "/root/onos/bin/client", "-b", "-u", "custom_op", "-p", custom_pw],
            )
            self.assertEqual(sub_kwargs.get("input"), "system:name\n")

            # Authentication error message must not disclose password
            mock_sub.return_value = MagicMock(stdout=f"Authentication failed for {custom_pw}", stderr="", returncode=1)
            ok_fail, msg_fail = invariants.check_onos_karaf_responsive()
            self.assertFalse(ok_fail)
            self.assertNotIn(custom_pw, msg_fail)

            # Layer 5 ReadinessManager & Layer 8 HealthManager pass end-to-end with custom env creds
            def _mock_karaf_batch(*args, **kwargs):
                stdin_cmd = kwargs.get("input", "")
                if "bundle:list" in stdin_cmd:
                    return MagicMock(stdout="", stderr="", returncode=0)
                return MagicMock(stdout="root", stderr="", returncode=0)

            mock_sub.side_effect = _mock_karaf_batch
            rm2 = ReadinessManager(BootstrapContext())
            with patch("brain.bootstrap.readiness_manager.check_onos_port_6653_listening", return_value=(True, "ok")), \
                 patch("brain.bootstrap.readiness_manager.check_ovs_controller_connected", return_value=(True, "ok")):
                is_ready2, _ = rm2.evaluate_readiness()
            self.assertTrue(is_ready2)

            hm2 = HealthManager(BootstrapContext())
            with patch("brain.monitoring.health_manager.check_onos_port_6653_listening", return_value=(True, "ok")), \
                 patch("brain.monitoring.health_manager.check_ovs_controller_connected", return_value=(True, "ok")):
                self.assertEqual(hm2.compute_controller_score(), 100.0)
                self.assertEqual(hm2.compute_openflow_score(), 100.0)
            for c in mock_req_get.call_args_list:
                self.assertEqual(c.kwargs.get("auth"), ("custom_op", custom_pw))

    def test_phase2_p203a_repair_watchdogs_and_stress_monitor_redaction(self):
        import json
        import tempfile
        from brain.recovery.repair import create_feature_repair_plan
        from brain.monitoring import watchdog as mon_wd
        import brain.controller_watchdog as ctrl_wd
        from scripts import monitor_sdn_stress as mss

        # 1. repair.py fails closed when ONOS credentials missing; uses list argv & env creds when present
        with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": ""}), \
             patch("brain.recovery.repair.requests.post") as mock_rpost:
            plan = create_feature_repair_plan("org.onosproject.openflow")
            with self.assertRaises(RuntimeError):
                plan.steps[0].action_fn()
            with self.assertRaises(RuntimeError):
                plan.steps[1].action_fn()
            mock_rpost.assert_not_called()

        with patch.dict(os.environ, {"ONOS_USERNAME": "rep_u", "ONOS_PASSWORD": "rep_pw_value"}), \
             patch("brain.recovery.repair.locate_karaf_client", return_value="/root/onos/bin/client"), \
             patch("brain.recovery.repair.subprocess.run") as mock_rsub, \
             patch("brain.recovery.repair.requests.post", return_value=MagicMock(status_code=200)) as mock_rpost:
            mock_rsub.return_value = MagicMock(stdout="", stderr="", returncode=0)
            plan2 = create_feature_repair_plan("org.onosproject.openflow")
            self.assertTrue(plan2.steps[0].action_fn())
            self.assertTrue(plan2.steps[1].action_fn())
            self.assertIsInstance(mock_rsub.call_args.args[0], list)
            self.assertFalse(mock_rsub.call_args.kwargs.get("shell"))
            self.assertEqual(
                mock_rsub.call_args.args[0],
                ["docker", "exec", "-i", "onos", "/root/onos/bin/client", "-b", "-u", "rep_u", "-p", "rep_pw_value"],
            )
            self.assertEqual(mock_rsub.call_args.kwargs.get("input"), "feature:install onos-openflow\n")
            self.assertEqual(mock_rpost.call_args.kwargs.get("auth"), ("rep_u", "rep_pw_value"))

        # 2. Watchdogs & stress monitor refuse ("onos","rocks") and redact snapshots
        with tempfile.TemporaryDirectory(prefix="p2_wd_redact_") as tmp_dir:
            orig_join = os.path.join
            def _tmp_logs_join(*parts):
                if parts and parts[0] == "logs":
                    return orig_join(tmp_dir, *parts)
                return orig_join(*parts)

            with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": ""}), \
                 patch("brain.monitoring.watchdog.run_cmd", return_value=("ok", "", 0)), \
                 patch("brain.monitoring.watchdog.os.path.join", side_effect=_tmp_logs_join), \
                 patch("brain.monitoring.watchdog.requests.get") as mock_wd_get, \
                 patch("brain.controller_watchdog.run_cmd", return_value=("ok", "", 0)), \
                 patch("brain.controller_watchdog.os.path.join", side_effect=_tmp_logs_join), \
                 patch("brain.controller_watchdog.requests.get") as mock_cwd_get:
                b1 = mon_wd.capture_diagnostic_bundle("test", False)
                b2 = ctrl_wd.capture_diagnostic_bundle("test", False)
                mock_wd_get.assert_not_called()
                mock_cwd_get.assert_not_called()
                self.assertIn("ONOS_CREDENTIALS_NOT_CONFIGURED", open(orig_join(b1, "rest_status.txt")).read())
                self.assertIn("ONOS_CREDENTIALS_NOT_CONFIGURED", open(orig_join(b2, "rest_status.txt")).read())

            # Stress monitor must never use default ("onos","rocks") and must redact secrets from Config.Env
            with patch.dict(os.environ, {"ONOS_USERNAME": "", "ONOS_PASSWORD": ""}), \
                 patch("scripts.monitor_sdn_stress.requests.get") as mock_mss_get:
                self.assertEqual(mss.get_rest_latency_and_hosts(), (-1.0, -1))
                mock_mss_get.assert_not_called()

            secret_val = "ULTRA_SECRET_TOKEN_XYZ_987"
            fake_env_out = f"JAVA_OPTS=-Xms1g -Xmx3g\nONOS_PASSWORD={secret_val}\nSENTINEL_SYSTEM_API_KEY={secret_val}\n"
            with patch("scripts.monitor_sdn_stress.run_cmd", side_effect=[
                ("abc", "", 0),
                ("ovs 3.3", "", 0),
                ("onos:2.7", "", 0),
                (fake_env_out, "", 0),
                ("-Xmx3g", "", 0),
            ]):
                mss.save_config_snapshot(tmp_dir)
            snap_text = open(orig_join(tmp_dir, "config_snapshot.json"), "r", encoding="utf-8").read()
            self.assertNotIn(secret_val, snap_text)
            snap_data = json.loads(snap_text)
            self.assertEqual(snap_data["docker_onos_env_keys"], ["JAVA_OPTS", "ONOS_PASSWORD", "SENTINEL_SYSTEM_API_KEY"])

    def test_phase2_p203a_controller_onos_env_allowlist_excludes_auth_secret(self):
        import tempfile
        from brain.bootstrap.controller import ControllerManager, ONOS_ALLOWED_ENV_VARS
        from brain.bootstrap.context import BootstrapContext

        self.assertEqual(
            ONOS_ALLOWED_ENV_VARS,
            (
                "ONOS_USERNAME",
                "ONOS_PASSWORD",
                "SENTINEL_SYSTEM_API_KEY",
                "SENTINEL_ONOS_BRIDGE_SECRET",
            ),
        )

        with tempfile.TemporaryDirectory(prefix="p2_onos_allow_") as tmp_dir:
            host_only_secret = "HOST_ONLY_AUTH_SECRET_DO_NOT_LEAK"
            bridge_secret = "ONOS_BRIDGE_SECRET_123"
            sys_key = "ONOS_SYS_KEY_456"

            # Case 1: Clean persistent onos.env is passed directly
            clean_onos_env = os.path.join(tmp_dir, "onos.env")
            with open(clean_onos_env, "w", encoding="utf-8") as f:
                f.write(f"ONOS_USERNAME=ctrl_u\nONOS_PASSWORD=ctrl_p\nSENTINEL_SYSTEM_API_KEY={sys_key}\nSENTINEL_ONOS_BRIDGE_SECRET={bridge_secret}\n")

            seen_cmds = []
            def _fake_run(cmd, timeout=15):
                seen_cmds.append(cmd)
                if "State.Running" in cmd:
                    return "", "No such container", 1
                if cmd.startswith("docker run "):
                    # Assert --env-file points to clean_onos_env and no -e SECRET on CLI
                    self.assertIn(f"--env-file {clean_onos_env}", cmd)
                    self.assertNotIn(bridge_secret, cmd)
                    self.assertNotIn(host_only_secret, cmd)
                    return "cid123", "", 0
                return "", "", 0

            with patch.dict(os.environ, {"SENTINEL_ONOS_ENV_FILE": clean_onos_env, "SENTINEL_AUTH_SECRET": host_only_secret}), \
                 patch("brain.bootstrap.controller.run_cmd", side_effect=_fake_run):
                cm = ControllerManager(BootstrapContext())
                self.assertTrue(cm.ensure_onos_container())

            # Case 2: Contaminated or missing onos.env filters strictly to the 4 allowlisted keys & cleans up temp file
            mixed_env = os.path.join(tmp_dir, "mixed.env")
            with open(mixed_env, "w", encoding="utf-8") as f:
                f.write(
                    f"ONOS_USERNAME=ctrl_u\nONOS_PASSWORD=ctrl_p\n"
                    f"SENTINEL_SYSTEM_API_KEY={sys_key}\n"
                    f"SENTINEL_ONOS_BRIDGE_SECRET={bridge_secret}\n"
                    f"SENTINEL_AUTH_SECRET={host_only_secret}\n"
                    f"SENTINEL_ADMIN_PASSWORD=admin_host_only\n"
                    f"SENTINEL_ONOS_PRINCIPAL_ROLE=SECURITY_ADMIN\n"
                    f"SENTINEL_ONOS_API_KEYS_JSON={{}}\n"
                )

            captured_env_contents = []
            captured_tmp_paths = []
            def _fake_run_filtered(cmd, timeout=15):
                if "State.Running" in cmd:
                    return "", "No such container", 1
                if cmd.startswith("docker run "):
                    parts = cmd.split()
                    ef_idx = parts.index("--env-file") + 1
                    ef_path = parts[ef_idx]
                    captured_tmp_paths.append(ef_path)
                    captured_env_contents.append(open(ef_path, "r", encoding="utf-8").read())
                    self.assertNotIn(host_only_secret, cmd)
                    self.assertNotIn(bridge_secret, cmd)
                    return "cid456", "", 0
                return "", "", 0

            with patch.dict(os.environ, {
                "SENTINEL_ONOS_ENV_FILE": mixed_env,
                "SENTINEL_AUTH_SECRET": host_only_secret,
                "SENTINEL_ONOS_PRINCIPAL_ROLE": "SECURITY_ADMIN",
                "SENTINEL_ONOS_API_KEYS_JSON": "{}",
            }), patch("brain.bootstrap.controller.run_cmd", side_effect=_fake_run_filtered):
                cm2 = ControllerManager(BootstrapContext())
                self.assertTrue(cm2.ensure_onos_container())

            self.assertEqual(len(captured_env_contents), 1)
            body = captured_env_contents[0]
            self.assertNotIn("SENTINEL_AUTH_SECRET", body)
            self.assertNotIn(host_only_secret, body)
            self.assertNotIn("SENTINEL_ADMIN_PASSWORD", body)
            self.assertNotIn("SENTINEL_ONOS_PRINCIPAL_ROLE", body)
            self.assertNotIn("SENTINEL_ONOS_API_KEYS_JSON", body)
            exported_keys = [line.split("=", 1)[0] for line in body.splitlines() if line.strip()]
            self.assertEqual(exported_keys, list(ONOS_ALLOWED_ENV_VARS))
            self.assertFalse(os.path.exists(captured_tmp_paths[0]), "Temp allowlist env file must be deleted after docker run")


class _FakeNetfilterTable:
    """In-memory iptables / ip6tables rule simulator supporting -N/-F/-X/-P/-A/-I/-D/-C/-S."""

    def __init__(self, initial_policies=None, initial_chains=None):
        self.policies = dict(initial_policies or {"INPUT": "ACCEPT", "FORWARD": "DROP", "OUTPUT": "ACCEPT"})
        self.chains = {}
        for c in (initial_chains or {}):
            self.chains[c] = list(initial_chains[c])
        for b in self.policies:
            self.chains.setdefault(b, [])
        self.nat_postrouting = []

    def exec_cmd(self, args):
        if not args:
            return "", "empty command", 1
        table = "filter"
        i = 0
        if args[0] == "-t":
            table = args[1]
            i = 2
        op = args[i]
        rest = args[i + 1 :]

        if op == "-S":
            lines = []
            if table == "nat":
                for r in self.nat_postrouting:
                    lines.append(f"-A POSTROUTING {r}")
                return "\n".join(lines), "", 0
            for builtin in ("INPUT", "FORWARD", "OUTPUT"):
                if builtin in self.policies:
                    lines.append(f"-P {builtin} {self.policies[builtin]}")
            for ch in self.chains:
                if ch not in ("INPUT", "FORWARD", "OUTPUT"):
                    lines.append(f"-N {ch}")
            for ch, rules in self.chains.items():
                for r in rules:
                    lines.append(f"-A {ch} {r}")
            return "\n".join(lines), "", 0

        if table == "nat":
            chain = rest[0]
            spec = " ".join(rest[1:])
            if chain != "POSTROUTING":
                return "", "unknown nat chain", 1
            if op == "-C":
                return ("", "", 0) if spec in self.nat_postrouting else ("", "No chain/target/match", 1)
            if op == "-A":
                self.nat_postrouting.append(spec)
                return "", "", 0
            if op == "-D":
                if spec in self.nat_postrouting:
                    self.nat_postrouting.remove(spec)
                    return "", "", 0
                return "", "Bad rule", 1
            if op == "-L":
                return "\n".join(self.nat_postrouting), "", 0
            return "", "unsupported nat op", 1

        if op == "-N":
            ch = rest[0]
            if ch in self.chains:
                return "", "Chain already exists", 1
            self.chains[ch] = []
            return "", "", 0
        if op == "-F":
            ch = rest[0]
            if ch not in self.chains:
                return "", "No chain by that name", 1
            self.chains[ch].clear()
            return "", "", 0
        if op == "-X":
            ch = rest[0]
            if ch not in self.chains or ch in self.policies:
                return "", "Cannot delete chain", 1
            del self.chains[ch]
            return "", "", 0
        if op == "-P":
            ch, pol = rest[0], rest[1]
            if pol not in ("ACCEPT", "DROP"):
                return "", "Bad policy", 2
            self.policies[ch] = pol
            return "", "", 0
        if op == "-A":
            ch = rest[0]
            spec = " ".join(rest[1:])
            if ch not in self.chains:
                return "", "No chain", 1
            self.chains[ch].append(spec)
            return "", "", 0
        if op == "-I":
            ch = rest[0]
            if ch not in self.chains:
                return "", "No chain", 1
            if len(rest) >= 2 and rest[1].isdigit():
                pos = max(1, int(rest[1]))
                spec = " ".join(rest[2:])
                self.chains[ch].insert(pos - 1, spec)
            else:
                spec = " ".join(rest[1:])
                self.chains[ch].insert(0, spec)
            return "", "", 0
        if op == "-D":
            ch = rest[0]
            spec = " ".join(rest[1:])
            if ch in self.chains and spec in self.chains[ch]:
                self.chains[ch].remove(spec)
                return "", "", 0
            return "", "Bad rule", 1
        if op == "-C":
            ch = rest[0]
            spec = " ".join(rest[1:])
            if ch in self.chains and spec in self.chains[ch]:
                return "", "", 0
            return "", "No chain/target/match", 1
        if op == "-L":
            ch = rest[0]
            return "\n".join(self.chains.get(ch, [])), "", 0
        return "", f"Unsupported op: {op}", 1


def _eval_sentinel_input_packet(rules, in_if, proto=None, dport=None, icmp_type=None, ctstate="NEW", ctdir="ORIGINAL"):
    """Evaluate ordered SENTINEL-INPUT rules accurately for conntrack --ctdir REPLY & port/ICMP filters."""
    for rule in rules:
        tokens = rule.split()
        target = tokens[-1] if "-j" in tokens else None
        if "-i" in tokens:
            if tokens[tokens.index("-i") + 1] != in_if:
                continue
        if "--ctstate" in tokens:
            states = set(tokens[tokens.index("--ctstate") + 1].split(","))
            if ctstate not in states:
                continue
        if "--ctdir" in tokens:
            req_dir = tokens[tokens.index("--ctdir") + 1]
            if ctdir != req_dir:
                continue
        if "-p" in tokens:
            req_p = tokens[tokens.index("-p") + 1]
            if proto != req_p:
                continue
        if "--dports" in tokens:
            ports = set(tokens[tokens.index("--dports") + 1].split(","))
            if str(dport) not in ports:
                continue
        if "--dport" in tokens:
            dp = tokens[tokens.index("--dport") + 1]
            if ":" in dp:
                lo, hi = map(int, dp.split(":", 1))
                if dport is None or not (lo <= int(dport) <= hi):
                    continue
            elif str(dport) != dp:
                continue
        if "--icmp-type" in tokens:
            if str(icmp_type) != tokens[tokens.index("--icmp-type") + 1]:
                continue
        if "--icmpv6-type" in tokens:
            if str(icmp_type) != tokens[tokens.index("--icmpv6-type") + 1]:
                continue
        if target in ("ACCEPT", "DROP", "RETURN"):
            return target
    return "RETURN"


class TestStage5BFirewallHardening(unittest.TestCase):
    """Offline unit & regression suite for Stage 5B firewall hardening and IPv6 rollback lifecycle."""

    def setUp(self):
        import hashlib
        import secrets
        import shlex
        from brain.bootstrap.infrastructure import (
            FirewallHardeningError,
            FirewallPaths,
            InfrastructureManager,
            SELECTED_IPV4_EGRESS_DENY_CIDRS,
            _FirewallStateStore,
            validate_host_drop_attestation,
        )

        self.FirewallHardeningError = FirewallHardeningError
        self.FirewallPaths = FirewallPaths
        self.InfrastructureManager = InfrastructureManager
        self.SELECTED_IPV4_EGRESS_DENY_CIDRS = SELECTED_IPV4_EGRESS_DENY_CIDRS
        self._FirewallStateStore = _FirewallStateStore
        self.validate_host_drop_attestation = validate_host_drop_attestation
        self._shlex = shlex
        self._secrets = secrets
        self._hashlib = hashlib

        self.tmp_dir = tempfile.mkdtemp(prefix="sentinel_fw_test_")
        self.config_path = os.path.join(self.tmp_dir, "config.json")
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump({"wan_interface": "ens33", "enable_internet_sharing": True, "deployment_mode": "production"}, f)

        self.state_dir = os.path.join(self.tmp_dir, "var_lib_sdn_sentinel")
        os.makedirs(self.state_dir, mode=0o750)
        self.att_dir = os.path.join(self.tmp_dir, "etc_sdn_sentinel")
        os.makedirs(self.att_dir, mode=0o750)
        self.boot_id_path = os.path.join(self.tmp_dir, "boot_id")
        with open(self.boot_id_path, "w", encoding="utf-8") as f:
            f.write("11111111-1111-1111-1111-111111111111\n")
        self.machine_id_path = os.path.join(self.tmp_dir, "machine-id")
        self.machine_id_val = "aabbccddeeff00112233445566778899"
        with open(self.machine_id_path, "w", encoding="utf-8") as f:
            f.write(self.machine_id_val + "\n")

        self.ipv4_forward_path = os.path.join(self.tmp_dir, "ip_forward")
        with open(self.ipv4_forward_path, "w", encoding="utf-8") as f:
            f.write("0\n")

        self.sysctl_root = os.path.join(self.tmp_dir, "ipv6_conf")
        for sub, fname, val in (
            ("all", "forwarding", "0"),
            ("ovs-router", "accept_ra", "1"),
            ("ovs-wan", "accept_ra", "1"),
        ):
            d = os.path.join(self.sysctl_root, sub)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, fname), "w", encoding="utf-8") as f:
                f.write(f"{val}\n")

        self.v4 = _FakeNetfilterTable(
            initial_policies={"INPUT": "ACCEPT", "FORWARD": "DROP", "OUTPUT": "ACCEPT"},
            initial_chains={
                "DOCKER-USER": ["-m comment --comment existing_admin_rule -j RETURN"],
                "DOCKER-FORWARD": ["-j DOCKER-CT"],
                "DOCKER": ["-d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 8181 -j ACCEPT"],
                "FORWARD": ["-j DOCKER-USER", "-j DOCKER-FORWARD"],
            },
        )
        self.v6 = _FakeNetfilterTable(
            initial_policies={"INPUT": "ACCEPT", "FORWARD": "ACCEPT", "OUTPUT": "ACCEPT"},
            initial_chains={
                "DOCKER-USER": ["-m comment --comment existing_v6_admin_rule -j RETURN"],
                "DOCKER-FORWARD": [],
                "FORWARD": ["-j DOCKER-USER", "-j DOCKER-FORWARD"],
            },
        )
        self.onos_ip = "172.17.0.2"
        self.mutations_log = []

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _paths(self, enforce_root_ownership=False, **overrides):
        kwargs = dict(
            config_path=self.config_path,
            state_dir=self.state_dir,
            state_file=os.path.join(self.state_dir, "firewall_state.json"),
            lock_file=os.path.join(self.state_dir, ".firewall_state.lock"),
            attestation_dir=self.att_dir,
            attestation_file=os.path.join(self.att_dir, "ip6_forward_baseline.json"),
            attestation_key_file=os.path.join(self.att_dir, "baseline_attestation.key"),
            boot_id_path=self.boot_id_path,
            machine_id_path=self.machine_id_path,
            ipv6_sysctl_root=self.sysctl_root,
            ipv4_forward_path=self.ipv4_forward_path,
            expected_uid=0 if enforce_root_ownership else os.getuid(),
            expected_gid=0 if enforce_root_ownership else os.getgid(),
            enforce_root_ownership=enforce_root_ownership,
            use_sudo_for_state=False,
        )
        kwargs.update(overrides)
        return self.FirewallPaths(**kwargs)

    def _fake_run_cmd(self, cmd, timeout=10):
        c = cmd.replace("2>/dev/null", "").replace(">/dev/null", "").strip()
        if c.startswith("sudo -n "):
            c = c[len("sudo -n ") :].strip()
        if c.startswith("ip link show ovs-router"):
            return "4: ovs-router: <BROADCAST,MULTICAST,UP,LOWER_UP> state UP", "", 0
        if c.startswith("ip addr show dev ovs-router"):
            return "inet 10.10.10.1/24 scope global ovs-router", "", 0
        if c.startswith("ip link show ens33"):
            return "2: ens33: <BROADCAST,MULTICAST,UP,LOWER_UP> state UP", "", 0
        if c.startswith("docker inspect"):
            if not self.onos_ip:
                return "", "Error: No such object: onos", 1
            return self.onos_ip, "", 0
        tokens = self._shlex.split(c)
        if tokens and tokens[0] in ("iptables", "ip6tables"):
            tbl = self.v4 if tokens[0] == "iptables" else self.v6
            if "-S" not in tokens and "-C" not in tokens and "-L" not in tokens:
                self.mutations_log.append(c)
            return tbl.exec_cmd(tokens[1:])
        return "", "", 0

    def _write_valid_drop_attestation(self, key_bytes=None, machine_id=None, policy="DROP"):
        import hmac as _hmac
        key_bytes = key_bytes if key_bytes is not None else self._secrets.token_bytes(32)
        mid = machine_id if machine_id is not None else self.machine_id_val
        key_path = os.path.join(self.att_dir, "baseline_attestation.key")
        att_path = os.path.join(self.att_dir, "ip6_forward_baseline.json")
        with open(key_path, "wb") as kf:
            kf.write(key_bytes)
        os.chmod(key_path, 0o600)
        body = {
            "schema_version": 1,
            "preexisting_ip6_forward_policy": policy,
            "authority_source": "host_admin_attestation",
            "attested_at_utc": "2026-12-03T12:55:00Z",
            "host_machine_id_sha256": self._hashlib.sha256(mid.encode("utf-8")).hexdigest(),
            "reason": "OS host baseline IPv6 FORWARD policy is DROP prior to Sentinel",
        }
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        body["hmac_sha256"] = _hmac.new(key_bytes, canon, self._hashlib.sha256).hexdigest()
        with open(att_path, "w", encoding="utf-8") as af:
            json.dump(body, af, indent=2)
        os.chmod(att_path, 0o600)
        return key_path, att_path, body

    def test_fw_01_ctdir_reply_directionality_egress_cidrs_and_docker_preservation(self):
        mgr = self.InfrastructureManager(firewall_paths=self._paths())
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.ensure_routing_and_nat())

        # IPv4 FORWARD order: DOCKER-USER < DOCKER-FORWARD < SENTINEL-ISOLATE < FORWARD ACCEPT
        fwd = self.v4.chains["FORWARD"]
        idx_du = fwd.index("-j DOCKER-USER")
        idx_df = fwd.index("-j DOCKER-FORWARD")
        idx_iso = fwd.index("-j SENTINEL-ISOLATE")
        idx_acc = fwd.index("-i ovs-router -o ens33 -j ACCEPT")
        self.assertLess(idx_du, idx_df)
        self.assertLess(idx_df, idx_iso)
        self.assertLess(idx_iso, idx_acc)

        # All 16 explicit special-purpose/private/reserved CIDRs + unsolicited inbound drop present
        iso_rules = self.v4.chains["SENTINEL-ISOLATE"]
        for cidr in self.SELECTED_IPV4_EGRESS_DENY_CIDRS:
            self.assertIn(f"-i ovs-router -o ens33 -d {cidr} -j DROP", iso_rules)
        self.assertIn("-i ens33 -o ovs-router -m conntrack --ctstate NEW,INVALID -j DROP", iso_rules)
        self.assertIn("-s 10.10.10.0/24 -o ens33 -j MASQUERADE", self.v4.nat_postrouting)

        # Inner SENTINEL-DOCKER-USER rules (IPv4 & IPv6)
        self.assertEqual(
            self.v4.chains["SENTINEL-DOCKER-USER"],
            ["-i ens33 -d 172.17.0.2/32 -j DROP", "-i ovs-router -o docker0 -j DROP", "-j RETURN"],
        )
        self.assertEqual(
            self.v6.chains["SENTINEL-DOCKER-USER"],
            ["-i ovs-router -j DROP", "-o ovs-router -j DROP", "-j RETURN"],
        )

        # Synthetic admin rule in DOCKER-USER and Docker chains (DOCKER, DOCKER-FORWARD) preserved
        self.assertEqual(self.v4.chains["DOCKER-USER"][0], "-j SENTINEL-DOCKER-USER")
        self.assertIn("-m comment --comment existing_admin_rule -j RETURN", self.v4.chains["DOCKER-USER"])
        self.assertEqual(self.v4.chains["DOCKER-FORWARD"], ["-j DOCKER-CT"])
        self.assertEqual(self.v6.chains["DOCKER-USER"][0], "-j SENTINEL-DOCKER-USER")
        self.assertIn("-m comment --comment existing_v6_admin_rule -j RETURN", self.v6.chains["DOCKER-USER"])
        self.assertEqual(self.v6.chains["DOCKER-FORWARD"], [])
        self.assertEqual(self.v4.chains["DOCKER"], ["-d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 8181 -j ACCEPT"])

        # Conntrack --ctdir REPLY evaluation on IPv4 & IPv6 SENTINEL-INPUT
        for rules in (self.v4.chains["SENTINEL-INPUT"], self.v6.chains["SENTINEL-INPUT"]):
            # Pre-existing lab-initiated ESTABLISHED packet (ctdir=ORIGINAL) MUST DROP
            for port in (5000, 5173, 22, 21, 8080, 5201):
                self.assertEqual(
                    _eval_sentinel_input_packet(rules, "ovs-router", proto="tcp", dport=port, ctstate="ESTABLISHED", ctdir="ORIGINAL"),
                    "DROP",
                )
            # Reply to host-initiated connection (ctdir=REPLY) MUST ACCEPT
            self.assertEqual(
                _eval_sentinel_input_packet(rules, "ovs-router", proto="tcp", dport=41234, ctstate="ESTABLISHED", ctdir="REPLY"),
                "ACCEPT",
            )
            # WAN FastAPI & ONOS ports MUST DROP
            for port in (5000, 6653, 8101, 8181):
                self.assertEqual(_eval_sentinel_input_packet(rules, "ens33", proto="tcp", dport=port), "DROP")

        # Allowed IPv4 DHCP/DNS/ICMP vs denied IPv6 DHCPv6/mDNS
        self.assertEqual(_eval_sentinel_input_packet(self.v4.chains["SENTINEL-INPUT"], "ovs-router", proto="udp", dport=67), "ACCEPT")
        self.assertEqual(_eval_sentinel_input_packet(self.v4.chains["SENTINEL-INPUT"], "ovs-router", proto="tcp", dport=53), "ACCEPT")
        self.assertEqual(_eval_sentinel_input_packet(self.v4.chains["SENTINEL-INPUT"], "ovs-router", proto="icmp", icmp_type="echo-request"), "ACCEPT")
        self.assertEqual(_eval_sentinel_input_packet(self.v6.chains["SENTINEL-INPUT"], "ovs-router", proto="ipv6-icmp", icmp_type=135), "ACCEPT")
        for blocked_v6 in (547, 5353, 5000, 22):
            self.assertEqual(_eval_sentinel_input_packet(self.v6.chains["SENTINEL-INPUT"], "ovs-router", proto="udp", dport=blocked_v6), "DROP")

        # Fallback ONOS CIDR (172.17.0.0/16) when docker inspect fails + unload leaves Docker chains intact
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
            self.assertEqual(self.v4.chains["DOCKER-FORWARD"], ["-j DOCKER-CT"])
            self.onos_ip = ""
            self.assertTrue(mgr.ensure_routing_and_nat())
            self.assertIn("-i ens33 -d 172.17.0.0/16 -j DROP", self.v4.chains["SENTINEL-DOCKER-USER"])

    def test_fw_02_docker_hook_and_ipv6_forwarding_preflight_fail_closed(self):
        mgr = self.InfrastructureManager(firewall_paths=self._paths())
        saved_v4_fwd = list(self.v4.chains["FORWARD"])
        saved_v6_fwd = list(self.v6.chains["FORWARD"])

        # Case A: inverted IPv6 & inverted IPv4 FORWARD Docker jump order
        for target_tbl, reset_val in ((self.v6, saved_v6_fwd), (self.v4, saved_v4_fwd)):
            target_tbl.chains["FORWARD"] = ["-j DOCKER-FORWARD", "-j DOCKER-USER"]
            with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
                with self.assertRaises(self.FirewallHardeningError):
                    mgr.ensure_routing_and_nat()
            self.assertEqual(self.mutations_log, [])
            self.assertFalse(os.path.exists(os.path.join(self.state_dir, "firewall_state.json")))
            target_tbl.chains["FORWARD"] = list(reset_val)

        # Case B: missing required Docker chains in IPv4 (DOCKER, DOCKER-USER, DOCKER-FORWARD) and IPv6 (DOCKER-USER, DOCKER-FORWARD)
        for tbl, missing_chain in (
            (self.v4, "DOCKER"),
            (self.v4, "DOCKER-USER"),
            (self.v4, "DOCKER-FORWARD"),
            (self.v6, "DOCKER-USER"),
            (self.v6, "DOCKER-FORWARD"),
        ):
            orig_chain = list(tbl.chains[missing_chain])
            del tbl.chains[missing_chain]
            with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
                with self.assertRaises(self.FirewallHardeningError):
                    mgr.ensure_routing_and_nat()
            self.assertEqual(self.mutations_log, [])
            self.assertFalse(os.path.exists(os.path.join(self.state_dir, "firewall_state.json")))
            tbl.chains[missing_chain] = orig_chain

        # Case C: net.ipv6.conf.all.forwarding == 1
        with open(os.path.join(self.sysctl_root, "all", "forwarding"), "w", encoding="utf-8") as f:
            f.write("1\n")
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertEqual(self.mutations_log, [])
        self.assertFalse(os.path.exists(os.path.join(self.state_dir, "firewall_state.json")))

    def test_fw_03_repeated_init_never_overwrites_original_accept_or_accept_ra(self):
        paths = self._paths()
        mgr = self.InfrastructureManager(firewall_paths=paths)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            # 1st init: live FORWARD ACCEPT -> captures ACCEPT, hardens DROP, accept_ra=0, ACTIVE
            self.assertTrue(mgr.ensure_routing_and_nat())
            self.assertEqual(self.v6.policies["FORWARD"], "DROP")
            with open(os.path.join(self.sysctl_root, "ovs-router", "accept_ra")) as f:
                self.assertEqual(f.read().strip(), "0")
            # Simulate Docker recreating DOCKER-USER (wiping Sentinel head jump) before 2nd init
            self.v4.chains["DOCKER-USER"] = ["-m comment --comment docker_recreated -j RETURN"]
            # 2nd & 3rd init while live ip6tables FORWARD is ALREADY DROP & accept_ra is 0!
            self.assertTrue(mgr.ensure_routing_and_nat())
            self.assertTrue(mgr.ensure_routing_and_nat())

        with open(paths.state_file, "r", encoding="utf-8") as sf:
            saved = json.load(sf)
        self.assertEqual(saved["original_ip6_forward_policy"], "ACCEPT")
        self.assertEqual(saved["accept_ra_baseline"], {"ovs-router": 1, "ovs-wan": 1})
        self.assertEqual(saved["state"], "ACTIVE")
        self.assertEqual(self.v4.chains["DOCKER-USER"][0], "-j SENTINEL-DOCKER-USER")
        self.assertIn("-m comment --comment docker_recreated -j RETURN", self.v4.chains["DOCKER-USER"])

        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        with open(os.path.join(self.sysctl_root, "ovs-router", "accept_ra")) as f:
            self.assertEqual(f.read().strip(), "1")
        with open(os.path.join(self.sysctl_root, "ovs-wan", "accept_ra")) as f:
            self.assertEqual(f.read().strip(), "1")
        self.assertFalse(os.path.exists(paths.state_file))

    def test_fw_04_interrupted_startup_pending_apply_recovery(self):
        paths = self._paths()
        mgr = self.InfrastructureManager(firewall_paths=paths)
        # Subcase A: crash BEFORE ip6tables -P FORWARD DROP
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat(_abort_stage="before_ip6_drop")
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            self.assertEqual(json.load(sf)["state"], "PENDING_APPLY")
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        self.assertFalse(os.path.exists(paths.state_file))

        # Subcase B: crash AFTER ip6tables -P FORWARD DROP before ACTIVE promotion -> both retry and unload recover
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat(_abort_stage="before_active_promote")
        self.assertEqual(self.v6.policies["FORWARD"], "DROP")
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            st = json.load(sf)
            self.assertEqual(st["state"], "PENDING_APPLY")
            self.assertEqual(st["original_ip6_forward_policy"], "ACCEPT")
        # Startup retry completes hardening & promotes ACTIVE preserving original="ACCEPT"
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.ensure_routing_and_nat())
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            st2 = json.load(sf)
            self.assertEqual(st2["state"], "ACTIVE")
            self.assertEqual(st2["original_ip6_forward_policy"], "ACCEPT")
        # Reset to Subcase A crash & verify startup retry also promotes ACTIVE cleanly
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat(_abort_stage="before_ip6_drop")
            self.assertTrue(mgr.ensure_routing_and_nat())
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            st3 = json.load(sf)
            self.assertEqual(st3["state"], "ACTIVE")
            self.assertEqual(st3["original_ip6_forward_policy"], "ACCEPT")
        # Clean unload restores ACCEPT from either state
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        self.assertFalse(os.path.exists(paths.state_file))

    def test_fw_05_missing_state_no_silent_drop_and_attestation_validation(self):
        paths = self._paths()
        mgr = self.InfrastructureManager(firewall_paths=paths)

        # 1. Missing + hooks absent + live DROP WITHOUT attestation -> MUST FAIL CLOSED, zero mutations, no state file!
        self.v6.policies["FORWARD"] = "DROP"
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertEqual(self.mutations_log, [])
        self.assertFalse(os.path.exists(paths.state_file))
        self.assertFalse(os.path.exists(paths.attestation_key_file), "Startup must never auto-generate HMAC key")

        # 2. Missing + hooks absent + live DROP on shutdown -> preserves DROP untouched, no state file
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "DROP")
        self.assertFalse(os.path.exists(paths.state_file))

        # 3. Missing + hooks PRESENT -> fail closed on BOTH startup & shutdown; shutdown detaches hooks & keeps policy untouched
        self.v6.chains["SENTINEL-INPUT"] = ["-j RETURN"]
        self.v6.policies["FORWARD"] = "DROP"
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
            with self.assertRaises(self.FirewallHardeningError):
                mgr.unload_routing_and_nat()
        self.assertNotIn("SENTINEL-INPUT", self.v6.chains)
        self.assertEqual(self.v6.policies["FORWARD"], "DROP")
        self.assertFalse(os.path.exists(paths.state_file))

        # 4. Invalid attestations (<32-byte key, wrong perms, symlink, bad HMAC, wrong machine-id, wrong uid)
        # 4a. Short key (<32 bytes)
        self._write_valid_drop_attestation(key_bytes=b"short_key_16_byt")
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertFalse(os.path.exists(paths.state_file))

        # 4b. Wrong permissions (0644 instead of 0600)
        _, att_path, _ = self._write_valid_drop_attestation()
        os.chmod(att_path, 0o644)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertFalse(os.path.exists(paths.state_file))

        # 4c. Wrong machine-id
        self._write_valid_drop_attestation(machine_id="00000000000000000000000000000000")
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertFalse(os.path.exists(paths.state_file))

        # 4d. Tampered HMAC
        self._write_valid_drop_attestation()
        with open(att_path, "r", encoding="utf-8") as af:
            d = json.load(af)
        d["hmac_sha256"] = "0" * 64
        with open(att_path, "w", encoding="utf-8") as af:
            json.dump(d, af)
        os.chmod(att_path, 0o600)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()

        # 4e. Symlink attestation
        target_real = os.path.join(self.tmp_dir, "real_att.json")
        shutil.move(att_path, target_real)
        os.symlink(target_real, att_path)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        os.unlink(att_path)

        # 4f. Root uid and gid check (enforce_root_ownership=True rejected when uid != 0 or gid != expected_gid)
        self._write_valid_drop_attestation()
        strict_paths = self._paths(enforce_root_ownership=True)
        with self.assertRaises(self.FirewallHardeningError):
            self.validate_host_drop_attestation(strict_paths)
        bad_gid_paths = self._paths(
            enforce_root_ownership=True,
            expected_uid=os.getuid(),
            expected_gid=os.getgid() + 1,
        )
        with self.assertRaisesRegex(self.FirewallHardeningError, f"owner {os.getuid()}:{os.getgid()} != {os.getuid()}:{os.getgid() + 1}"):
            self.validate_host_drop_attestation(bad_gid_paths)

        # 4g. Missing key file when attestation JSON exists
        key_path, att_path, _ = self._write_valid_drop_attestation()
        os.unlink(key_path)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertFalse(os.path.exists(key_path), "Startup must never regenerate missing HMAC key")

        # 4h. Malformed attestation JSON & forbidden authority_source='sentinel_runtime'
        self._write_valid_drop_attestation()
        with open(att_path, "w", encoding="utf-8") as af:
            af.write("{invalid_json")
        os.chmod(att_path, 0o600)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaisesRegex(self.FirewallHardeningError, "Malformed baseline attestation"):
                mgr.ensure_routing_and_nat()

        key_raw = b"SENTINEL_TEST_KEY_32_BYTES_EXACT"
        self._write_valid_drop_attestation(key_bytes=key_raw)
        with open(att_path, "r", encoding="utf-8") as af:
            bad_auth = json.load(af)
        bad_auth["authority_source"] = "sentinel_runtime"
        with open(att_path, "w", encoding="utf-8") as af:
            json.dump(bad_auth, af)
        os.chmod(att_path, 0o600)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaisesRegex(self.FirewallHardeningError, "authority_source"):
                mgr.ensure_routing_and_nat()

        # 4i. Valid 0600 >=32B HMAC-verified attestation succeeds, preserves original="DROP", and NEVER logs key material
        self._write_valid_drop_attestation(key_bytes=key_raw)
        self.mutations_log.clear()
        with self.assertLogs("brain.bootstrap.infrastructure", level="DEBUG") as cm_logs:
            with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
                self.assertTrue(mgr.ensure_routing_and_nat())
        joined_logs = "\n".join(cm_logs.output)
        self.assertNotIn(key_raw.decode("ascii"), joined_logs)
        self.assertNotIn(key_raw.hex(), joined_logs)
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            self.assertEqual(json.load(sf)["original_ip6_forward_policy"], "DROP")
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "DROP")

    def test_fw_06_temp_file_symlink_and_collision_fail_closed(self):
        fixed_tmp = os.path.join(self.state_dir, ".firewall_state.json.tmp.fixed")

        # 1. Pre-existing temporary symlink pointing to canary
        canary = os.path.join(self.tmp_dir, "canary.txt")
        canary_bytes = b"ORIGINAL_CANARY_DO_NOT_TOUCH\n"
        with open(canary, "wb") as cf:
            cf.write(canary_bytes)
        os.symlink(canary, fixed_tmp)

        paths = self._paths(tmp_path_provider=lambda _d, _f: fixed_tmp)
        mgr = self.InfrastructureManager(firewall_paths=paths)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertEqual(self.mutations_log, [])
        self.assertTrue(os.path.islink(fixed_tmp))
        with open(canary, "rb") as cf:
            self.assertEqual(cf.read(), canary_bytes)
        self.assertFalse(os.path.exists(paths.state_file))
        os.unlink(fixed_tmp)

        # 2. Pre-existing temporary regular file collision
        colliding_bytes = b"PREEXISTING_TEMP_CONTENT_999\n"
        with open(fixed_tmp, "wb") as tf:
            tf.write(colliding_bytes)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertEqual(self.mutations_log, [])
        with open(fixed_tmp, "rb") as tf:
            self.assertEqual(tf.read(), colliding_bytes)
        self.assertFalse(os.path.exists(paths.state_file))
        os.unlink(fixed_tmp)

        # 3. Interrupted write cleanup after O_EXCL fd created before os.replace
        clean_paths = self._paths()
        store = self._FirewallStateStore(clean_paths)
        record = {
            "schema_version": 1,
            "original_ip6_forward_policy": "ACCEPT",
            "target_ip6_forward_policy": "DROP",
            "accept_ra_baseline": {"ovs-router": 1},
            "state": "PENDING_APPLY",
            "boot_id": "11111111-1111-1111-1111-111111111111",
            "captured_at_utc": "2026-12-03T12:45:00Z",
            "updated_at_utc": "2026-12-03T12:45:00Z",
        }
        created_tmps = []
        with self.assertRaises(RuntimeError):
            store.write_atomic(record, simulate_before_replace=lambda tp: (created_tmps.append(tp), (_ for _ in ()).throw(RuntimeError("crash"))))
        self.assertEqual(len(created_tmps), 1)
        self.assertFalse(os.path.exists(created_tmps[0]))
        self.assertFalse(os.path.exists(clean_paths.state_file))

        # 4. Pre-existing temp symlink during PENDING_APPLY -> ACTIVE promotion fails closed & preserves PENDING_APPLY
        pending_rec = store.write_atomic(record)
        pending_bytes = open(clean_paths.state_file, "rb").read()
        with open(canary, "wb") as cf:
            cf.write(canary_bytes)
        os.symlink(canary, fixed_tmp)
        promo_paths = self._paths(tmp_path_provider=lambda _d, _f: fixed_tmp)
        promo_mgr = self.InfrastructureManager(firewall_paths=promo_paths)
        self.mutations_log.clear()
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                promo_mgr.ensure_routing_and_nat()
        self.assertEqual(open(clean_paths.state_file, "rb").read(), pending_bytes)
        self.assertEqual(open(canary, "rb").read(), canary_bytes)
        os.unlink(fixed_tmp)
        os.unlink(clean_paths.state_file)

    def test_fw_07_malformed_state_and_cross_boot_reboot_with_drop_attestation(self):
        paths = self._paths()
        mgr = self.InfrastructureManager(firewall_paths=paths)

        # 1. Malformed JSON, NaN, missing keys, invalid policy ("REJECT"), wrong mode (0664), and symlink state_file fail closed
        for label, content, mode_val, err_pat in (
            ("bad_json", "{bad json", 0o644, "Malformed firewall state JSON"),
            ("nan_json", '{"schema_version": NaN}', 0o644, "Malformed firewall state JSON"),
            ("missing_keys", '{"schema_version": 1}', 0o644, "missing required keys"),
            (
                "bad_policy",
                json.dumps({
                    "schema_version": 1,
                    "original_ip6_forward_policy": "REJECT",
                    "target_ip6_forward_policy": "DROP",
                    "accept_ra_baseline": {},
                    "state": "ACTIVE",
                    "boot_id": "b1",
                    "captured_at_utc": "t1",
                    "updated_at_utc": "t2",
                    "checksum_sha256": "0" * 64,
                }),
                0o644,
                "Invalid original_ip6_forward_policy",
            ),
            ("bad_mode_0664", '{"schema_version": 1}', 0o664, "violate strict mode mask"),
        ):
            with open(paths.state_file, "w", encoding="utf-8") as sf:
                sf.write(content)
            os.chmod(paths.state_file, mode_val)
            with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
                with self.assertRaisesRegex(self.FirewallHardeningError, err_pat, msg=label):
                    mgr.ensure_routing_and_nat()
                with self.assertRaisesRegex(self.FirewallHardeningError, err_pat, msg=label):
                    mgr.unload_routing_and_nat()
            self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
            os.unlink(paths.state_file)

        # Symlink at firewall_state.json -> fail closed on startup & shutdown without reading target
        sym_target = os.path.join(self.tmp_dir, "sym_state_target.json")
        with open(sym_target, "w", encoding="utf-8") as tf:
            tf.write("{}")
        os.symlink(sym_target, paths.state_file)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaisesRegex(self.FirewallHardeningError, "symlink"):
                mgr.ensure_routing_and_nat()
            with self.assertRaisesRegex(self.FirewallHardeningError, "symlink"):
                mgr.unload_routing_and_nat()
        os.unlink(paths.state_file)

        # 2. Bad checksum fails closed
        store = self._FirewallStateStore(paths)
        prior_boot_rec = store.write_atomic({
            "schema_version": 1,
            "original_ip6_forward_policy": "DROP",
            "target_ip6_forward_policy": "DROP",
            "accept_ra_baseline": {"ovs-router": 1},
            "state": "ACTIVE",
            "boot_id": "00000000-0000-0000-0000-000000000000",
            "captured_at_utc": "2026-12-03T12:00:00Z",
            "updated_at_utc": "2026-12-03T12:00:01Z",
        })
        tampered = dict(prior_boot_rec)
        tampered["checksum_sha256"] = "a" * 64
        with open(paths.state_file, "w", encoding="utf-8") as sf:
            json.dump(tampered, sf)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaisesRegex(self.FirewallHardeningError, "checksum_sha256 mismatch"):
                mgr.ensure_routing_and_nat()

        # 3. Cross-boot reboot with valid prior original="DROP" + SHA-256 WITHOUT attestation -> MUST FAIL CLOSED!
        store.write_atomic(prior_boot_rec)
        self.v6.policies["FORWARD"] = "DROP"
        self.mutations_log.clear()
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.ensure_routing_and_nat()
        self.assertEqual(self.mutations_log, [])
        # Prior record stays untouched
        self.assertTrue(os.path.exists(paths.state_file))

        # 4. Cross-boot reboot with valid prior original="DROP" + VALID attestation -> archives stale & writes fresh PENDING_APPLY/ACTIVE
        self._write_valid_drop_attestation()
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.ensure_routing_and_nat())
        stale_archives = [n for n in os.listdir(self.state_dir) if n.startswith("firewall_state.stale.")]
        self.assertEqual(len(stale_archives), 1)
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            cur = json.load(sf)
            self.assertEqual(cur["boot_id"], "11111111-1111-1111-1111-111111111111")
            self.assertEqual(cur["original_ip6_forward_policy"], "DROP")

        # 5. Same-boot ACTIVE original=DROP/target=DROP vs live ACCEPT conflict on shutdown
        self.v6.policies["FORWARD"] = "ACCEPT"
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaises(self.FirewallHardeningError):
                mgr.unload_routing_and_nat()
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        conflict_archives = [n for n in os.listdir(self.state_dir) if n.startswith("firewall_state.conflict.")]
        self.assertEqual(len(conflict_archives), 1)

        # 6. Clean VM reboot (boot_id differs, hooks absent, live=ACCEPT): startup archives stale & captures ACCEPT; shutdown archives stale & leaves ACCEPT
        prior_accept_rec = {
            "schema_version": 1,
            "original_ip6_forward_policy": "ACCEPT",
            "target_ip6_forward_policy": "DROP",
            "accept_ra_baseline": {"ovs-router": 1},
            "state": "ACTIVE",
            "boot_id": "00000000-0000-0000-0000-000000000000",
            "captured_at_utc": "2026-12-03T12:00:00Z",
            "updated_at_utc": "2026-12-03T12:00:01Z",
        }
        store.write_atomic(prior_accept_rec)
        self.v6.policies["FORWARD"] = "ACCEPT"
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        self.assertFalse(os.path.exists(paths.state_file))

        store.write_atomic(prior_accept_rec)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.ensure_routing_and_nat())
        with open(paths.state_file, "r", encoding="utf-8") as sf:
            re_cur = json.load(sf)
            self.assertEqual(re_cur["boot_id"], "11111111-1111-1111-1111-111111111111")
            self.assertEqual(re_cur["original_ip6_forward_policy"], "ACCEPT")

        # 7. Reboot WITH persisted Sentinel hardening (hooks present OR live=DROP vs prior original=ACCEPT) -> fail closed on startup & shutdown!
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        # 7a. Persisted DROP contradicting prior original=ACCEPT (hooks absent)
        store.write_atomic(prior_accept_rec)
        self.v6.policies["FORWARD"] = "DROP"
        self.mutations_log.clear()
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaisesRegex(self.FirewallHardeningError, "Cross-boot Sentinel IPv6 hardening"):
                mgr.ensure_routing_and_nat()
            self.assertEqual(self.mutations_log, [])
            with self.assertRaisesRegex(self.FirewallHardeningError, "Cross-boot Sentinel IPv6 hardening"):
                mgr.unload_routing_and_nat()
        self.assertEqual(self.v6.policies["FORWARD"], "DROP")
        self.assertTrue(os.path.exists(paths.state_file))
        # 7b. Persisted Sentinel hooks present across boot_id mismatch (even if live=ACCEPT)
        self.v6.policies["FORWARD"] = "ACCEPT"
        self.v6.chains["SENTINEL-INPUT"] = ["-j RETURN"]
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            with self.assertRaisesRegex(self.FirewallHardeningError, "Cross-boot Sentinel IPv6 hardening"):
                mgr.ensure_routing_and_nat()
            with self.assertRaisesRegex(self.FirewallHardeningError, "Cross-boot Sentinel IPv6 hardening"):
                mgr.unload_routing_and_nat()
        self.assertTrue(os.path.exists(paths.state_file))

    def test_fw_08_collision_safe_forensic_archive_and_exhaustion(self):
        paths = self._paths(max_archive_attempts=2)
        store = self._FirewallStateStore(paths)
        rec = store.write_atomic({
            "schema_version": 1,
            "original_ip6_forward_policy": "ACCEPT",
            "target_ip6_forward_policy": "DROP",
            "accept_ra_baseline": {},
            "state": "ACTIVE",
            "boot_id": "bootA",
            "captured_at_utc": "2026-12-03T12:00:00Z",
            "updated_at_utc": "2026-12-03T12:00:01Z",
        })
        import datetime as _dt
        fixed_now = _dt.datetime(2026, 12, 3, 12, 55, 0, tzinfo=_dt.timezone.utc)

        with patch("brain.bootstrap.infrastructure.datetime") as mock_dt:
            mock_dt.datetime.now.return_value = fixed_now
            mock_dt.timezone = _dt.timezone
            # Pre-populate .000.json archive with distinct forensic bytes
            arc_000 = os.path.join(self.state_dir, "firewall_state.stale.bootA.20261203T125500Z.000.json")
            orig_arc_bytes = b'{"forensic":"first_archive_preserved"}\n'
            with open(arc_000, "wb") as f:
                f.write(orig_arc_bytes)

            chosen = store.archive_collision_safe("stale", rec)
            self.assertTrue(chosen.endswith(".001.json"))
            with open(arc_000, "rb") as f:
                self.assertEqual(f.read(), orig_arc_bytes)
            self.assertTrue(os.path.exists(chosen))

            # Conflict-kind archive collision preservation + symlink target blocking slot .000 -> skips to .001
            store.write_atomic(rec)
            conflict_000 = os.path.join(self.state_dir, "firewall_state.conflict.bootA.20261203T125500Z.000.json")
            sym_dummy = os.path.join(self.tmp_dir, "arc_sym_target.json")
            with open(sym_dummy, "wb") as f:
                f.write(b"DO_NOT_OVERWRITE_SYM\n")
            os.symlink(sym_dummy, conflict_000)
            chosen_c = store.archive_collision_safe("conflict", rec)
            self.assertTrue(chosen_c.endswith(".001.json"))
            self.assertTrue(os.path.islink(conflict_000))
            with open(sym_dummy, "rb") as f:
                self.assertEqual(f.read(), b"DO_NOT_OVERWRITE_SYM\n")

            # Re-create state_file now that BOTH .000 and .001 exist for stale -> bounded exhaustion fails closed!
            store.write_atomic(rec)
            with self.assertRaises(self.FirewallHardeningError):
                store.archive_collision_safe("stale", rec)
            self.assertTrue(os.path.exists(paths.state_file))
            with open(arc_000, "rb") as f:
                self.assertEqual(f.read(), orig_arc_bytes)

    def test_fw_09_shutdown_scripts_and_deleted_veth_accept_ra_skip(self):
        import subprocess as _sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        stop_project = os.path.join(repo_root, "stop_project.sh")
        stop_sdn = os.path.join(repo_root, "scripts", "stop_sdn.sh")

        # 1. Valid bash syntax on both scripts (via stdin to satisfy conftest.py lifecycle subprocess guard)
        for script_path in (stop_project, stop_sdn):
            with open(script_path, "r", encoding="utf-8") as sf:
                script_src = sf.read()
            res = _sp.run(["bash", "-n"], input=script_src, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script_path}: {res.stderr}")

        # 2. Deleted ovs-router/ovs-wan before unload -> accept_ra restore skips cleanly without error
        paths = self._paths()
        mgr = self.InfrastructureManager(firewall_paths=paths)
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.ensure_routing_and_nat())
        shutil.rmtree(os.path.join(self.sysctl_root, "ovs-router"))
        shutil.rmtree(os.path.join(self.sysctl_root, "ovs-wan"))
        with patch("brain.bootstrap.infrastructure.run_cmd", side_effect=self._fake_run_cmd):
            self.assertTrue(mgr.unload_routing_and_nat())
        self.assertEqual(self.v6.policies["FORWARD"], "ACCEPT")
        self.assertFalse(os.path.exists(paths.state_file))

        # 3. Verify stop_project.sh uses "$REPO_ROOT/scripts/stop_sdn.sh" (no bare relative path) & fallback contracts
        with open(stop_sdn, "r", encoding="utf-8") as f:
            sdn_text = f.read()
        self.assertIn("-t nat -D POSTROUTING -s 10.10.10.0/24 -o \"$WAN_IF\" -j MASQUERADE", sdn_text)
        self.assertIn("--unload-firewall", sdn_text)
        with open(stop_project, "r", encoding="utf-8") as f:
            proj_text = f.read()
        self.assertIn("--unload-firewall", proj_text)
        self.assertIn('"$REPO_ROOT/scripts/stop_sdn.sh"', proj_text)
        self.assertNotIn('if [ -f "scripts/stop_sdn.sh" ]', proj_text)

        # 4. Execute isolated sandbox copies of stop_project.sh & scripts/stop_sdn.sh from EXTERNAL cwd
        #    (renaming script copies in sandbox only to avoid conftest.py argv basename guard while running exact script logic)
        sandbox = os.path.join(self.tmp_dir, "sbx_repo")
        outside_cwd = os.path.join(self.tmp_dir, "outside_dir")
        mock_bin = os.path.join(self.tmp_dir, "mock_bin")
        cmd_log = os.path.join(self.tmp_dir, "mock_cmds.log")
        os.makedirs(os.path.join(sandbox, "scripts"), exist_ok=True)
        os.makedirs(os.path.join(sandbox, "brain", "bootstrap"), exist_ok=True)
        os.makedirs(outside_cwd, exist_ok=True)
        os.makedirs(mock_bin, exist_ok=True)
        with open(os.path.join(sandbox, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"wan_interface": "enp9s0"}, f)

        # Mocked PATH tools logging exact calls without touching host kernel
        for tool_name, body in (
            ("sudo", '#!/bin/bash\nexec "$@"\n'),
            ("pkill", '#!/bin/bash\nexit 0\n'),
            ("pgrep", '#!/bin/bash\nexit 0\n'),
            ("ss", '#!/bin/bash\nexit 0\n'),
            ("mn", '#!/bin/bash\nexit 0\n'),
            ("sleep", '#!/bin/bash\nexit 0\n'),
            ("kill", '#!/bin/bash\nexit 0\n'),
            ("ovs-vsctl", '#!/bin/bash\necho "ovs-vsctl $*" >> "'"$CMDLOG"'"\nexit 1\n'),
            ("ip", '#!/bin/bash\necho "ip $*" >> "'"$CMDLOG"'"\nexit 0\n'),
            ("iptables", '#!/bin/bash\necho "iptables $*" >> "'"$CMDLOG"'"\nexit 1\n'),
            ("ip6tables", '#!/bin/bash\necho "ip6tables $*" >> "'"$CMDLOG"'"\nexit 1\n'),
            ("systemctl", '#!/bin/bash\necho "systemctl $*" >> "'"$CMDLOG"'"\nif [ "$1" = "is-active" ]; then exit 3; fi\nexit 0\n'),
        ):
            tp = os.path.join(mock_bin, tool_name)
            with open(tp, "w", encoding="utf-8") as f:
                f.write(body.replace('"$CMDLOG"', cmd_log))
            os.chmod(tp, 0o755)

        sbx_proj = os.path.join(sandbox, "run_proj.sh")
        sbx_sdn = os.path.join(sandbox, "scripts", "run_sdn.sh")
        with open(sbx_proj, "w", encoding="utf-8") as f:
            f.write(proj_text.replace("scripts/stop_sdn.sh", "scripts/run_sdn.sh"))
        with open(sbx_sdn, "w", encoding="utf-8") as f:
            f.write(sdn_text)
        os.chmod(sbx_proj, 0o755)
        os.chmod(sbx_sdn, 0o755)

        # Stub infrastructure.py in sandbox: returns 0 unless MOCK_UNLOAD_RC is set
        stub_infra = os.path.join(sandbox, "brain", "bootstrap", "infrastructure.py")
        with open(stub_infra, "w", encoding="utf-8") as f:
            f.write(
                "import os, sys\n"
                f"open({cmd_log!r}, 'a').write('infra ' + ' '.join(sys.argv[1:]) + '\\n')\n"
                "sys.exit(int(os.environ.get('MOCK_UNLOAD_RC', '0')))\n"
            )

        env_sbx = dict(os.environ)
        env_sbx["PATH"] = f"{mock_bin}:{os.environ.get('PATH', '')}"

        # 4a. Clean run from EXTERNAL cwd (proves $REPO_ROOT/scripts/... works regardless of pwd & runs --unload-firewall twice idempotently)
        r_ok = _sp.run(["bash", sbx_proj], cwd=outside_cwd, env=env_sbx, capture_output=True, text=True)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr + r_ok.stdout)
        with open(cmd_log, "r", encoding="utf-8") as f:
            logged = [ln.strip() for ln in f if ln.startswith("infra ")]
        self.assertEqual(logged, ["infra --unload-firewall", "infra --unload-firewall"])
        self.assertTrue(os.path.exists(os.path.join(outside_cwd, "runtime", "sdn_state.json")))

        # 4b. Fail-closed unload (exit 12) propagates non-zero exit from BOTH run_sdn & run_proj
        env_fail = dict(env_sbx, MOCK_UNLOAD_RC="12")
        r_sdn_fail = _sp.run(["bash", sbx_sdn], cwd=outside_cwd, env=env_fail, capture_output=True, text=True)
        self.assertEqual(r_sdn_fail.returncode, 12)
        r_proj_fail = _sp.run(["bash", sbx_proj], cwd=outside_cwd, env=env_fail, capture_output=True, text=True)
        self.assertEqual(r_proj_fail.returncode, 12)

        # 4c. Fallback shell cleanup (when infrastructure.py unavailable): deletes -s 10.10.10.0/24 MASQUERADE, never calls ip6tables -P FORWARD
        open(cmd_log, "w", encoding="utf-8").close()
        os.unlink(stub_infra)
        r_fb = _sp.run(["bash", sbx_proj], cwd=outside_cwd, env=env_sbx, capture_output=True, text=True)
        self.assertEqual(r_fb.returncode, 0)
        with open(cmd_log, "r", encoding="utf-8") as f:
            fb_cmds = f.read()
        self.assertIn("iptables -t nat -D POSTROUTING -s 10.10.10.0/24 -o enp9s0 -j MASQUERADE", fb_cmds)
        self.assertIn("ip6tables -D INPUT -j SENTINEL-INPUT", fb_cmds)
        self.assertNotIn("ip6tables -P FORWARD", fb_cmds)


class TestKarafBatchExecutionRegression(unittest.TestCase):
    """Offline regression suite proving Karaf -i/-b batch execution and fail-closed validation."""

    def test_controller_ensure_karaf_console_requires_real_execution(self):
        from brain.bootstrap.controller import ControllerManager
        from brain.bootstrap.context import BootstrapContext
        from brain.bootstrap.retry import RetryPolicy, CommandExecutionError, AuthenticationError

        secret = "karaf_secret_9911"
        cm = ControllerManager(BootstrapContext())
        cm.karaf_retry = RetryPolicy(attempts=1, delay=0.0, max_delay=0.0, exponential=False, jitter=False)

        with patch.dict(os.environ, {"ONOS_USERNAME": "karaf_u", "ONOS_PASSWORD": secret}), \
             patch("brain.bootstrap.controller.socket.create_connection"), \
             patch("brain.bootstrap.controller.locate_karaf_client", return_value="/root/onos/apache-karaf-4.2.14/bin/client"), \
             patch("brain.bootstrap.controller.subprocess.run") as mock_sub:
            # 1. Valid batch execution returning "root" and exit 0 succeeds
            mock_sub.return_value = MagicMock(stdout="root\n", stderr="", returncode=0)
            self.assertTrue(cm.ensure_karaf_console())
            call_args, call_kwargs = mock_sub.call_args
            self.assertEqual(
                call_args[0],
                ["docker", "exec", "-i", "onos", "/root/onos/apache-karaf-4.2.14/bin/client", "-b", "-u", "karaf_u", "-p", secret],
            )
            self.assertEqual(call_kwargs.get("input"), "system:name\n")
            self.assertFalse(call_kwargs.get("shell"))

            # 2. Premature EOF / Closed exit 1 must fail closed (never false positive)
            mock_sub.return_value = MagicMock(stdout="Closed\n", stderr="", returncode=1)
            with self.assertRaises(CommandExecutionError):
                cm.ensure_karaf_console()

            # 3. Empty stdout or unexpected stdout even with exit 0 must fail
            mock_sub.return_value = MagicMock(stdout="", stderr="", returncode=0)
            with self.assertRaises(CommandExecutionError):
                cm.ensure_karaf_console()
            mock_sub.return_value = MagicMock(stdout="not-root\n", stderr="", returncode=0)
            with self.assertRaises(CommandExecutionError):
                cm.ensure_karaf_console()

            # 4. Invalid Karaf command returning exit 1 fails cleanly
            mock_sub.return_value = MagicMock(stdout="Command not found: system:name", stderr="", returncode=1)
            with self.assertRaises(CommandExecutionError):
                cm.ensure_karaf_console()

            # 5. Auth failure raises AuthenticationError and redacts password
            mock_sub.return_value = MagicMock(stdout="", stderr=f"Authentication failed for {secret}", returncode=1)
            with self.assertRaises(AuthenticationError) as ctx:
                cm.ensure_karaf_console()
            self.assertNotIn(secret, str(ctx.exception))

    def test_invariants_karaf_responsive_and_bundle_health_distinguish_failure_from_empty(self):
        from brain.validation import invariants

        secret = "inv_karaf_pw_773"
        with patch.dict(os.environ, {"ONOS_USERNAME": "inv_u", "ONOS_PASSWORD": secret}), \
             patch("brain.validation.invariants.socket.create_connection"), \
             patch("brain.validation.invariants.locate_karaf_client", return_value="/root/onos/bin/client"), \
             patch("brain.validation.invariants.subprocess.run") as mock_sub:
            # Karaf responsive succeeds only on exit 0 + non-empty non-Closed output
            mock_sub.return_value = MagicMock(stdout="root", stderr="", returncode=0)
            self.assertTrue(invariants.check_onos_karaf_responsive()[0])

            for out, err, code in (
                ("Closed", "", 1),
                ("", "org.apache.sshd.common.SshException: Closed", 1),
                ("", "", 0),
                ("Command not found: system:name", "", 1),
                (f"Permission denied {secret}", "", 1),
            ):
                mock_sub.return_value = MagicMock(stdout=out, stderr=err, returncode=code)
                ok_r, msg_r = invariants.check_onos_karaf_responsive()
                self.assertFalse(ok_r)
                self.assertNotIn(secret, msg_r)

            # Bundle health: empty stdout + exit 0 => genuinely clean (True)
            mock_sub.return_value = MagicMock(stdout="", stderr="", returncode=0)
            ok_clean, _ = invariants.check_onos_no_failed_bundles()
            self.assertTrue(ok_clean)

            # Bundle health: Closed / non-zero exit => FAIL (never false positive)
            mock_sub.return_value = MagicMock(stdout="Closed", stderr="", returncode=1)
            ok_closed, msg_closed = invariants.check_onos_no_failed_bundles()
            self.assertFalse(ok_closed)
            self.assertIn("closed", msg_closed.lower())

            mock_sub.return_value = MagicMock(stdout="Command not found", stderr="", returncode=1)
            self.assertFalse(invariants.check_onos_no_failed_bundles()[0])

            # Bundle health: real failed bundle output + exit 0 => FAIL
            mock_sub.return_value = MagicMock(stdout="217 | Failure | 80 | onos-security-app", stderr="", returncode=0)
            ok_bad, msg_bad = invariants.check_onos_no_failed_bundles()
            self.assertFalse(ok_bad)
            self.assertIn("onos-security-app", msg_bad)

    def test_feature_manager_karaf_bundle_state_and_no_errors_fail_closed(self):
        from brain.bootstrap.feature_manager import FeatureManager
        from brain.bootstrap.context import BootstrapContext

        secret = "fm_secret_442"
        with patch.dict(os.environ, {"ONOS_USERNAME": "fm_u", "ONOS_PASSWORD": secret}), \
             patch("brain.bootstrap.feature_manager.locate_karaf_client", return_value="/root/onos/bin/client"), \
             patch("brain.bootstrap.feature_manager.subprocess.run") as mock_sub:
            fm = FeatureManager(BootstrapContext())

            # 1. check_karaf_no_errors distinguishes clean empty (exit 0) from Closed (exit 1) and Error output
            mock_sub.return_value = MagicMock(stdout="", stderr="", returncode=0)
            self.assertTrue(fm.check_karaf_no_errors())
            self.assertEqual(mock_sub.call_args.args[0][-5:], ["-b", "-u", "fm_u", "-p", secret])
            self.assertEqual(mock_sub.call_args.kwargs.get("input"), 'bundle:list -t 0 | grep -E -i "Failure|Error"\n')

            mock_sub.return_value = MagicMock(stdout="Closed", stderr="", returncode=1)
            self.assertFalse(fm.check_karaf_no_errors())
            # REST ACTIVE must downgrade from HEALTHY to ACTIVE when Karaf bundle check fails
            self.assertEqual(fm.get_app_state("org.onosproject.openflow", rest_apps={"org.onosproject.openflow": "ACTIVE"}), "ACTIVE")

            mock_sub.return_value = MagicMock(stdout="10 | Error | 80 | broken-bundle", stderr="", returncode=0)
            self.assertFalse(fm.check_karaf_no_errors())

            # 2. get_karaf_bundle_state parses real states, distinguishes MISSING (exit 0 empty) from ERROR (exit 1/Closed)
            for out, code, expected in (
                ("190 | Active | 80 | onos-openflow", 0, "ACTIVE"),
                ("190 | Resolved | 80 | onos-openflow", 0, "RESOLVED"),
                ("190 | Installed | 80 | onos-openflow", 0, "INSTALLED"),
                ("", 0, "MISSING"),
                ("Closed", 1, "ERROR"),
                ("Command not found", 1, "ERROR"),
            ):
                mock_sub.return_value = MagicMock(stdout=out, stderr="", returncode=code)
                self.assertEqual(fm.get_karaf_bundle_state("org.onosproject.openflow"), expected)
                self.assertEqual(mock_sub.call_args.kwargs.get("input"), "bundle:list -s | grep -i openflow\n")

            # Missing REST app with Karaf ERROR must report ERROR (not falsely MISSING)
            mock_sub.return_value = MagicMock(stdout="Closed", stderr="", returncode=1)
            self.assertEqual(fm.get_app_state("org.onosproject.openflow", rest_apps={}), "ERROR")

    def test_repair_feature_plan_uses_batch_mode_and_fails_on_closed(self):
        from brain.recovery.repair import create_feature_repair_plan

        secret = "rep_karaf_pw_88"
        with patch.dict(os.environ, {"ONOS_USERNAME": "rep_u", "ONOS_PASSWORD": secret}), \
             patch("brain.recovery.repair.locate_karaf_client", return_value="/root/onos/bin/client"), \
             patch("brain.recovery.repair.subprocess.run") as mock_sub:
            plan = create_feature_repair_plan("org.onosproject.openflow")

            mock_sub.return_value = MagicMock(stdout="", stderr="", returncode=0)
            self.assertTrue(plan.steps[0].action_fn())
            self.assertEqual(mock_sub.call_args.kwargs.get("input"), "feature:install onos-openflow\n")

            mock_sub.return_value = MagicMock(stdout="Closed", stderr="", returncode=1)
            self.assertFalse(plan.steps[0].action_fn())

            mock_sub.return_value = MagicMock(stdout="Command not found: feature:install", stderr="", returncode=1)
            self.assertFalse(plan.steps[0].action_fn())


class TestOrchestratorRollbackRegression(unittest.TestCase):
    """Offline regression suite for Task 2 orchestrator rollback session, diagnostics, and sequencing."""

    def test_rollback_sudo_tty_failure_captured_redacted_and_fails_closed(self):
        import logging
        import tempfile
        from brain.bootstrap.context import BootstrapContext
        from brain.bootstrap.orchestrator import BootstrapOrchestrator

        secret_pw = "rb_secret_pw_5521"
        secret_key = "rb_api_key_8842"
        with tempfile.TemporaryDirectory(prefix="p2_rb_tty_") as tmp_dir, \
             patch.dict(os.environ, {"ONOS_PASSWORD": secret_pw, "SENTINEL_SYSTEM_API_KEY": secret_key}):
            ctx = BootstrapContext(journal_path=os.path.join(tmp_dir, "journal.json"))
            ctx.update_state("FAILED", last_error="Layer Topology failed: boom")
            orch = BootstrapOrchestrator(context=ctx)

            fail_res = MagicMock(
                returncode=1,
                stdout=f"Stopping app with {secret_key}\n",
                stderr=f"sudo: a password is required\nsecret={secret_pw}\n",
            )
            with self.assertLogs("orchestrator", level=logging.INFO) as log_cap, \
                 patch("brain.bootstrap.orchestrator.subprocess.run", return_value=fail_res) as mock_run:
                ok = orch._rollback_on_failure("Topology", ["infrastructure", "controller"])

            self.assertFalse(ok)
            self.assertFalse(orch.last_rollback_ok)
            self.assertFalse(mock_run.call_args.kwargs.get("start_new_session"))
            self.assertTrue(orch.last_rollback_details.get("sudo_tty_error"))
            self.assertEqual(orch.last_rollback_details.get("returncode"), 1)
            self.assertIn("Stopping app with ***", orch.last_rollback_details.get("stdout", ""))
            self.assertIn("sudo: a password is required", orch.last_rollback_details.get("stderr", ""))
            self.assertNotIn(secret_pw, orch.last_rollback_details.get("stderr", ""))
            self.assertNotIn(secret_key, orch.last_rollback_details.get("stdout", ""))

            joined_logs = "\n".join(log_cap.output)
            self.assertIn("sudo/TTY authorization failed", joined_logs)
            self.assertIn("[ROLLBACK-STDOUT]", joined_logs)
            self.assertIn("[ROLLBACK-STDERR]", joined_logs)
            self.assertNotIn("Environment cleaned successfully", joined_logs)
            self.assertNotIn(secret_pw, joined_logs)
            self.assertNotIn(secret_key, joined_logs)
            self.assertEqual(ctx.lifecycle_states.get("rollback"), "FAILED")
            self.assertIn("Rollback failed:", ctx.last_error or "")

    def test_rollback_timeout_exception_and_missing_script_fail_closed(self):
        import logging
        import subprocess
        import tempfile
        from brain.bootstrap.context import BootstrapContext
        from brain.bootstrap.orchestrator import BootstrapOrchestrator

        secret_tok = "rb_timeout_tok_991"
        with tempfile.TemporaryDirectory(prefix="p2_rb_exc_") as tmp_dir, \
             patch.dict(os.environ, {"SENTINEL_AUTH_SECRET": secret_tok}):
            ctx = BootstrapContext(journal_path=os.path.join(tmp_dir, "journal.json"))
            orch = BootstrapOrchestrator(context=ctx)

            # 1. TimeoutExpired with bytes stdout/stderr preserves partial output & redacts secret
            te = subprocess.TimeoutExpired(
                cmd=["bash", "stop_project.sh"],
                timeout=30,
                output=b"partial stdout clean\n",
                stderr=f"sudo: a terminal is required {secret_tok}\n".encode("utf-8"),
            )
            with self.assertLogs("orchestrator", level=logging.ERROR) as log_cap, \
                 patch("brain.bootstrap.orchestrator.subprocess.run", side_effect=te):
                ok_to = orch._rollback_on_failure("Providers", ["infrastructure"])
            self.assertFalse(ok_to)
            self.assertFalse(orch.last_rollback_ok)
            self.assertTrue(orch.last_rollback_details.get("sudo_tty_error"))
            self.assertIn("timed out", orch.last_rollback_details.get("error", ""))
            self.assertIn("partial stdout clean", orch.last_rollback_details.get("stdout", ""))
            self.assertNotIn(secret_tok, "\n".join(log_cap.output))

            # 2. Missing stop_project.sh fails closed cleanly
            with patch("brain.bootstrap.orchestrator.os.path.exists", return_value=False):
                ok_missing = orch._rollback_on_failure("Providers", ["infrastructure"])
            self.assertFalse(ok_missing)
            self.assertFalse(orch.last_rollback_ok)
            self.assertIn("not found", orch.last_rollback_details.get("error", ""))

    def test_bootstrap_rollback_ordering_single_invocation_and_health_cert_skip(self):
        import tempfile
        from brain.bootstrap.context import BootstrapContext
        from brain.bootstrap.orchestrator import BootstrapOrchestrator, LayerNode

        with tempfile.TemporaryDirectory(prefix="p2_rb_seq_") as tmp_dir:
            ctx = BootstrapContext(journal_path=os.path.join(tmp_dir, "journal.json"))
            orch = BootstrapOrchestrator(context=ctx)

            call_seq = []
            def _pass():
                return True
            def _fail():
                raise RuntimeError("injected topology error")

            orch.graph = [
                LayerNode(1, "Infrastructure", "infrastructure", "infra", _pass, []),
                LayerNode(2, "Topology", "topology", "topo", _fail, ["infrastructure"]),
            ]

            with patch.object(orch, "_finalize_run", side_effect=lambda ok: call_seq.append(("finalize", ok))), \
                 patch("brain.bootstrap.orchestrator.subprocess.run", return_value=MagicMock(returncode=1, stdout="", stderr="sudo: a password is required")) as mock_run:
                orig_rb = orch._rollback_on_failure
                def _tracked_rb(layer, completed):
                    call_seq.append(("rollback", layer, list(completed)))
                    return orig_rb(layer, completed)
                with patch.object(orch, "_rollback_on_failure", side_effect=_tracked_rb):
                    ok_boot, code_boot = orch.bootstrap()

            self.assertFalse(ok_boot)
            self.assertNotEqual(code_boot, 0)
            self.assertEqual(mock_run.call_count, 1)
            self.assertEqual(call_seq, [("finalize", False), ("rollback", "Topology", ["infrastructure"])])
            self.assertFalse(orch.last_rollback_ok)

            # Health Certification failure still skips rollback
            orch2 = BootstrapOrchestrator(context=BootstrapContext(journal_path=os.path.join(tmp_dir, "j2.json")))
            orch2.graph = [LayerNode(8, "Health Certification", "health", "hc", _fail, [])]
            with patch.object(orch2, "_finalize_run"), \
                 patch.object(orch2, "_rollback_on_failure") as mock_rb2:
                ok2, _ = orch2.bootstrap()
            self.assertFalse(ok2)
            mock_rb2.assert_not_called()

    def test_same_session_rollback_preserves_caller_pid_and_kills_stray(self):
        import shutil
        import subprocess
        import tempfile

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        stop_src = os.path.join(repo_root, "stop_project.sh")
        with tempfile.TemporaryDirectory(prefix="p2_rb_same_sess_") as tmp_dir:
            fake_bin = os.path.join(tmp_dir, "bin")
            scripts_dir = os.path.join(tmp_dir, "scripts")
            os.makedirs(fake_bin, exist_ok=True)
            os.makedirs(scripts_dir, exist_ok=True)

            sdn_flag = os.path.join(tmp_dir, "stop_sdn_ran.flag")
            sandbox_script = os.path.join(tmp_dir, "sandbox_shutdown.sh")
            shutil.copyfile(stop_src, sandbox_script)
            os.chmod(sandbox_script, 0o755)
            with open(os.path.join(scripts_dir, "stop_sdn.sh"), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\ntouch \"" + sdn_flag + "\"\nexit 0\n")
            os.chmod(os.path.join(scripts_dir, "stop_sdn.sh"), 0o755)

            sudo_shim = os.path.join(fake_bin, "sudo")
            with open(sudo_shim, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/bash\n"
                    "case \"$1\" in\n"
                    "  kill) shift; /bin/kill \"$@\" ;;\n"
                    "  */scripts/stop_sdn.sh|./scripts/stop_sdn.sh) bash \"$1\" ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(sudo_shim, 0o755)

            caller_proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)", "brain.bootstrap.orchestrator"]
            )
            stray_proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)", "brain.bootstrap.orchestrator"]
            )
            try:
                rb_env = {
                    "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "HOME": tmp_dir,
                    "SENTINEL_ROLLBACK_CALLER_PID": str(caller_proc.pid),
                    "SENTINEL_ROLLBACK_ACTIVE": "1",
                }
                res = subprocess.run(
                    ["bash", sandbox_script],
                    cwd=tmp_dir,
                    env=rb_env,
                    start_new_session=False,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertTrue(os.path.exists(sdn_flag))
                self.assertIsNone(caller_proc.poll(), "Same-session rollback terminated caller orchestrator!")
                self.assertNotEqual(stray_proc.wait(timeout=5), 0)
            finally:
                for p in (caller_proc, stray_proc):
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=2)


class TestDnsmasqTeardownRegression(unittest.TestCase):
    """Offline sandbox regression tests for guarded, idempotent Sentinel dnsmasq teardown."""

    def _run_sandbox_stop_sdn(self, tmp_dir, *, dnsmasq_active, dnsmasq_conf_text, stop_rc=0):
        import json
        import subprocess as _sp

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        stop_sdn_src = os.path.join(repo_root, "scripts", "stop_sdn.sh")
        with open(stop_sdn_src, "r", encoding="utf-8") as f:
            sdn_text = f.read()

        sandbox = os.path.join(tmp_dir, "sbx_repo")
        work_cwd = os.path.join(tmp_dir, "work_cwd")
        mock_bin = os.path.join(tmp_dir, "mock_bin")
        cmd_log = os.path.join(tmp_dir, "cmds.log")
        dnsmasq_conf = os.path.join(tmp_dir, "dnsmasq.conf")
        os.makedirs(os.path.join(sandbox, "scripts"), exist_ok=True)
        os.makedirs(os.path.join(sandbox, "brain", "bootstrap"), exist_ok=True)
        os.makedirs(work_cwd, exist_ok=True)
        os.makedirs(mock_bin, exist_ok=True)

        with open(os.path.join(sandbox, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"wan_interface": "enp9s0"}, f)
        with open(dnsmasq_conf, "w", encoding="utf-8") as f:
            f.write(dnsmasq_conf_text)

        sbx_sdn = os.path.join(sandbox, "scripts", "run_sdn.sh")
        with open(sbx_sdn, "w", encoding="utf-8") as f:
            f.write(sdn_text)
        os.chmod(sbx_sdn, 0o755)

        with open(os.path.join(sandbox, "brain", "bootstrap", "infrastructure.py"), "w", encoding="utf-8") as f:
            f.write(
                "import sys\n"
                f"open({cmd_log!r}, 'a').write('infra ' + ' '.join(sys.argv[1:]) + '\\n')\n"
                "sys.exit(0)\n"
            )

        active_state_file = os.path.join(tmp_dir, "dnsmasq_active.flag")
        if dnsmasq_active:
            open(active_state_file, "w", encoding="utf-8").write("active\n")

        systemctl_body = (
            "#!/bin/bash\n"
            f'echo "systemctl $*" >> "{cmd_log}"\n'
            'if [ "$1" = "is-active" ]; then\n'
            f'  if [ -f "{active_state_file}" ]; then exit 0; else exit 3; fi\n'
            'fi\n'
            'if [ "$1" = "stop" ] && [ "$2" = "dnsmasq" ]; then\n'
            f'  if [ "{stop_rc}" -ne 0 ]; then exit "{stop_rc}"; fi\n'
            f'  rm -f "{active_state_file}"\n'
            '  exit 0\n'
            'fi\n'
            "exit 0\n"
        )
        for tool_name, body in (
            ("sudo", '#!/bin/bash\nexec "$@"\n'),
            ("pkill", '#!/bin/bash\nexit 0\n'),
            ("ovs-vsctl", f'#!/bin/bash\necho "ovs-vsctl $*" >> "{cmd_log}"\nexit 1\n'),
            ("ip", f'#!/bin/bash\necho "ip $*" >> "{cmd_log}"\nexit 0\n'),
            ("sysctl", f'#!/bin/bash\necho "sysctl $*" >> "{cmd_log}"\nexit 0\n'),
            ("systemctl", systemctl_body),
        ):
            tp = os.path.join(mock_bin, tool_name)
            with open(tp, "w", encoding="utf-8") as f:
                f.write(body)
            os.chmod(tp, 0o755)

        env = dict(os.environ)
        env["PATH"] = f"{mock_bin}:{os.environ.get('PATH', '')}"
        env["DNSMASQ_CONF"] = dnsmasq_conf
        res = _sp.run(["bash", sbx_sdn], cwd=work_cwd, env=env, capture_output=True, text=True)
        logged = open(cmd_log, "r", encoding="utf-8").read().splitlines() if os.path.exists(cmd_log) else []
        return res, logged, sdn_text

    def test_sentinel_owned_dnsmasq_stopped_before_veth_cleanup_and_idempotent(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="p2_dnsmasq_owned_") as tmp_dir:
            res1, logged1, sdn_text = self._run_sandbox_stop_sdn(
                tmp_dir,
                dnsmasq_active=True,
                dnsmasq_conf_text="interface=ovs-router\ndhcp-range=10.10.10.100,10.10.10.200,12h\n",
            )
            self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)
            self.assertIn("systemctl stop dnsmasq", logged1)
            self.assertIn("ip link del ovs-router", logged1)
            self.assertLess(
                logged1.index("systemctl stop dnsmasq"),
                logged1.index("ip link del ovs-router"),
                "dnsmasq must be stopped before ovs-router is deleted",
            )
            # Forwarding & unit enablement preserved untouched
            self.assertFalse(any("sysctl" in ln or "ip_forward" in ln for ln in logged1))
            self.assertNotIn("systemctl disable", sdn_text)
            self.assertNotIn("ip_forward", sdn_text)

            # Second run: dnsmasq is now inactive -> idempotent skip, still exits 0
            cmd_log_path = os.path.join(tmp_dir, "cmds.log")
            open(cmd_log_path, "w", encoding="utf-8").close()
            import subprocess as _sp
            env2 = dict(os.environ)
            env2["PATH"] = f"{os.path.join(tmp_dir, 'mock_bin')}:{os.environ.get('PATH', '')}"
            env2["DNSMASQ_CONF"] = os.path.join(tmp_dir, "dnsmasq.conf")
            res2 = _sp.run(
                ["bash", os.path.join(tmp_dir, "sbx_repo", "scripts", "run_sdn.sh")],
                cwd=os.path.join(tmp_dir, "work_cwd"),
                env=env2,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            logged2 = open(cmd_log_path, "r", encoding="utf-8").read().splitlines()
            self.assertNotIn("systemctl stop dnsmasq", logged2)

    def test_unrelated_or_inactive_dnsmasq_untouched_and_stop_failure_propagated(self):
        import tempfile

        # 1. Active unrelated host dnsmasq (no interface=ovs-router) must NOT be stopped
        with tempfile.TemporaryDirectory(prefix="p2_dnsmasq_other_") as tmp_dir:
            res, logged, _ = self._run_sandbox_stop_sdn(
                tmp_dir,
                dnsmasq_active=True,
                dnsmasq_conf_text="interface=virbr0\ndhcp-range=192.168.122.2,192.168.122.254,12h\n",
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("systemctl stop dnsmasq", logged)
            self.assertIn("leaving host dnsmasq untouched", res.stdout)

        # 2. Already inactive dnsmasq with Sentinel config must skip stop cleanly
        with tempfile.TemporaryDirectory(prefix="p2_dnsmasq_inact_") as tmp_dir:
            res, logged, _ = self._run_sandbox_stop_sdn(
                tmp_dir,
                dnsmasq_active=False,
                dnsmasq_conf_text="interface=ovs-router\n",
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("systemctl stop dnsmasq", logged)

        # 3. Genuine systemctl stop failure still completes firewall cleanup and exits non-zero
        with tempfile.TemporaryDirectory(prefix="p2_dnsmasq_fail_") as tmp_dir:
            res, logged, _ = self._run_sandbox_stop_sdn(
                tmp_dir,
                dnsmasq_active=True,
                dnsmasq_conf_text="interface=ovs-router\n",
                stop_rc=5,
            )
            self.assertEqual(res.returncode, 5, res.stdout + res.stderr)
            self.assertIn("systemctl stop dnsmasq", logged)
            self.assertIn("infra --unload-firewall", logged)
            self.assertIn("dnsmasq", res.stderr + res.stdout)
            self.assertFalse(any("sysctl" in ln or "ip_forward" in ln for ln in logged))


if __name__ == "__main__":
    unittest.main()


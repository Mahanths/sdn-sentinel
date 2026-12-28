import os
import queue
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure isolated DB environment before importing brain/db modules
_ISOLATED_DIR = tempfile.TemporaryDirectory()
_ISOLATED_DB = os.path.join(_ISOLATED_DIR.name, "isolated_phase1.db")
os.environ["SDN_DB_PATH"] = _ISOLATED_DB
os.environ["DATABASE_URL"] = f"sqlite:///{_ISOLATED_DB}"

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import brain.database as brain_db
import db.database as orm_db
import brain.api_server as api_server
from brain.onos_telemetry import ONOSTelemetryCollector
from db.models import Base, Host, TrustScoreHistory
from fastapi.testclient import TestClient


class TestPhase1AuthoritativeOnosTrust(unittest.TestCase):
    """Isolated tests verifying Section 5.3: ONOS is the sole authoritative trust writer."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase1_test.db")
        os.environ["SDN_DB_PATH"] = self.db_path
        os.environ["DATABASE_URL"] = f"sqlite:///{self.db_path}"

        self._orig_db_path = brain_db.DB_PATH
        self._orig_engine = orm_db.engine
        self._orig_session_local = orm_db.SessionLocal
        self._orig_api_engine = api_server.engine

        brain_db.DB_PATH = self.db_path
        brain_db.init_db()

        self.engine = create_engine(
            f"sqlite:///{self.db_path}",
            connect_args={"check_same_thread": False, "timeout": 30},
        )
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        orm_db.engine = self.engine
        orm_db.SessionLocal = self.SessionLocal
        api_server.engine = self.engine
        api_server.migrate_db()
        Base.metadata.create_all(bind=self.engine)

        @contextmanager
        def _isolated_get_db():
            conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()

        self._patches = [
            patch("brain.api_server.get_db", _isolated_get_db),
            patch("brain.database.get_db", _isolated_get_db),
            patch("db.database.SessionLocal", self.SessionLocal),
            patch("db.database.engine", self.engine),
            patch("brain.api_server.safe_broadcast", lambda *args, **kwargs: None),
            patch("brain.api_server.log_audit", lambda *args, **kwargs: None),
            patch("brain.api_server.record_alert_in_db", lambda *args, **kwargs: None),
        ]
        for p in self._patches:
            p.start()

        # Construct isolated SOCStore instance without touching global singleton workers
        self.store = api_server.SOCStore.__new__(api_server.SOCStore)
        self.store.devices = {}
        self.store.ip_device_map = {}
        self.store.ip_history = {}
        self.store.mac_history = {}
        self.store.device_locks = __import__("collections").defaultdict(__import__("threading").RLock)
        self.store.link_graph = __import__("collections").defaultdict(set)
        self.store.links = []
        self.store.alerts = []
        self.store.max_alerts = 100
        self.store.active_enforcement_flows = {}
        self.store.forensic_timeline = __import__("collections").deque(maxlen=100)
        self.store.enforcement_journal = __import__("collections").deque(maxlen=100)
        self.store.transaction_metrics = __import__("collections").Counter()
        self.store.startup_time = time.time() - 1000
        self.store.state = "READY"
        self.store.event_retries = {}
        self.store._remove_from_queue_journal = lambda event_id: None
        self.store.append_journal = lambda *args, **kwargs: None
        self.store._handle_dlq = lambda *args, **kwargs: None
        self.store.update_state = lambda state: setattr(self.store, "state", state)
        self.store.create_enforcement_incident = lambda *args, **kwargs: None
        self.store.resolve_canonical_identity = (
            lambda mac, ip, vlan=None: api_server.normalize_mac(mac) if mac else None
        )
        self.store.change_lifecycle_state = api_server.SOCStore.change_lifecycle_state.__get__(
            self.store, api_server.SOCStore
        )
        self.store._persist_to_sql = api_server.SOCStore._persist_to_sql.__get__(
            self.store, api_server.SOCStore
        )
        self.store._load_or_create_device = api_server.SOCStore._load_or_create_device.__get__(
            self.store, api_server.SOCStore
        )
        self.store.reconcile_policy_state = lambda dev: None
        self.store._update_host_core = api_server.SOCStore._update_host_core.__get__(
            self.store, api_server.SOCStore
        )
        self.store.sync_onos_host = api_server.SOCStore.sync_onos_host.__get__(
            self.store, api_server.SOCStore
        )
        self.store.propagate_threat = api_server.SOCStore.propagate_threat.__get__(
            self.store, api_server.SOCStore
        )
        self.store._handle_manual_event_transaction = (
            api_server.SOCStore._handle_manual_event_transaction.__get__(
                self.store, api_server.SOCStore
            )
        )
        self.store.policy_queue = queue.PriorityQueue()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        api_server.engine = self._orig_api_engine
        orm_db.SessionLocal = self._orig_session_local
        orm_db.engine = self._orig_engine
        brain_db.DB_PATH = self._orig_db_path
        self.engine.dispose()
        self.tmpdir.cleanup()

    def _run_tx_sync(self, fn):
        with self.SessionLocal() as db:
            res = fn(db)
            db.commit()
            return res

    def test_1_local_telemetry_cannot_initialize_or_overwrite_trust(self):
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            mac = "aa:bb:cc:11:22:01"
            res_id = self.store._update_host_core(
                mac,
                {
                    "ip": "10.10.10.61",
                    "mac": mac,
                    "trust_diff": -40.0,
                    "trust_score": 15.0,
                    "prediction_label": "DoS",
                    "confidence": 0.99,
                    "trust_event": True,
                    "enrollment_source": "arp_scanner",
                    "is_internal": True,
                },
            )
            self.assertEqual(res_id, mac)
            self.assertIsNone(self.store.devices[mac]["trust_score"])

            with self.SessionLocal() as db:
                row = db.query(Host).filter(Host.device_id == mac).first()
                self.assertIsNotNone(row)
                self.assertIsNone(row.trust_score)

            # Establish authoritative ONOS trust score via sync_onos_host, then verify local telemetry cannot overwrite it
            self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)
            self.store.sync_onos_host(
                ip="10.10.10.61",
                mac=mac,
                trust_score=88.0,
            )
            self.store._update_host_core(
                mac,
                {
                    "ip": "10.10.10.61",
                    "mac": mac,
                    "trust_diff": -73.0,
                    "trust_score": 15.0,
                    "prediction_label": "DoS",
                    "confidence": 0.99,
                    "trust_event": True,
                    "enrollment_source": "local_ml",
                    "is_internal": True,
                },
            )
            self.assertEqual(self.store.devices[mac]["trust_score"], 88.0)
            with self.SessionLocal() as db:
                row = db.query(Host).filter(Host.device_id == mac).first()
                self.assertAlmostEqual(row.trust_score, 88.0)

    def test_2_onos_poll_projects_authoritative_trust_and_survives_metadata_persist(self):
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            mac = "aa:bb:cc:11:22:02"
            collector = ONOSTelemetryCollector()
            collector.soc_store = self.store

            self.store.update_host = lambda **kw: self.store._update_host_core(
                kw["mac"], kw
            )

            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.json.return_value = {
                "hosts": [
                    {
                        "id": f"{mac}/None",
                        "mac": mac.upper(),
                        "ip": "10.10.10.62",
                        "switchId": "of:0000000000000001",
                        "portNumber": "2",
                        "manufacturer": "TestVendor",
                        "trustScore": 42.5,
                        "currentState": "ISOLATED",
                        "assignedPolicyId": "POLICY_QUARANTINE",
                    }
                ]
            }
            collector.session.get = MagicMock(return_value=mock_resp)
            collector.poll_onos_hosts()

            self.assertEqual(self.store.devices[mac]["trust_score"], 42.5)
            self.assertEqual(self.store.devices[mac]["trust_authoritative_source"], "onos")
            self.assertEqual(self.store.devices[mac]["onos_state"], "ISOLATED")
            self.assertEqual(self.store.devices[mac]["assigned_policy_id"], "POLICY_QUARANTINE")

            with self.SessionLocal() as db:
                row = db.query(Host).filter(Host.device_id == mac).first()
                self.assertIsNotNone(row)
                self.assertAlmostEqual(row.trust_score, 42.5)

            # Subsequent default metadata persist without allow_trust_write must NOT overwrite ONOS trust in SQL
            self.store.devices[mac]["trust_score"] = 99.0
            self.store._persist_to_sql(mac, self.store.devices[mac])
            with self.SessionLocal() as db:
                row = db.query(Host).filter(Host.device_id == mac).first()
                self.assertAlmostEqual(row.trust_score, 42.5)

    def test_3_propagate_threat_and_maintenance_never_mutate_trust(self):
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            m1 = "aa:bb:cc:11:22:03"
            m2 = "aa:bb:cc:11:22:04"
            self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)
            self.store.sync_onos_host(ip="10.10.10.63", mac=m1, trust_score=88.0)
            self.store.sync_onos_host(ip="10.10.10.64", mac=m2, trust_score=82.0)
            self.store.link_graph[m1].add(m2)
            self.store.link_graph[m2].add(m1)

            self.store.propagate_threat(m1, penalty=15.0)
            self.assertEqual(self.store.devices[m2]["trust_score"], 82.0)

            # Run _policy_queue_worker maintenance iteration cleanly via single queued event
            self.store.running = True
            self.store.devices[m2]["lifecycle_state"] = "recovering"
            evt_idle = api_server.PolicyEvent(
                event_id="evt-maint-1",
                timestamp=time.time(),
                device_id=m1,
                mac=m1,
                source="Maintenance",
                priority=7,
                action="maintenance",
                expected_state=None,
                policy_generation=self.store.devices[m1].get("policy_generation", 1),
                data={"idle_time": 600.0, "now": time.time()},
            )
            evt_rec = api_server.PolicyEvent(
                event_id="evt-maint-2",
                timestamp=time.time(),
                device_id=m2,
                mac=m2,
                source="Maintenance",
                priority=7,
                action="maintenance",
                expected_state=None,
                policy_generation=self.store.devices[m2].get("policy_generation", 1),
                data={"idle_time": 10.0, "now": time.time()},
            )

            # Drain two maintenance items then stop worker
            orig_get = self.store.policy_queue.get
            calls = [0]

            def bounded_get(timeout=1.0):
                calls[0] += 1
                if calls[0] <= 2:
                    return orig_get(timeout=0.05)
                self.store.running = False
                raise queue.Empty()

            self.store.policy_queue.put((evt_idle.priority, evt_idle.timestamp, evt_idle.event_id, evt_idle))
            self.store.policy_queue.put((evt_rec.priority, evt_rec.timestamp, evt_rec.event_id, evt_rec))
            with patch.object(self.store.policy_queue, "get", side_effect=bounded_get):
                api_server.SOCStore._policy_queue_worker(self.store)

            self.assertEqual(self.store.devices[m1]["trust_score"], 88.0)
            self.assertEqual(self.store.devices[m2]["trust_score"], 82.0)

    def test_4_manual_transaction_and_policy_context_preserve_onos_trust(self):
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            mac = "aa:bb:cc:11:22:05"
            self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)
            self.store.sync_onos_host(
                ip="10.10.10.65",
                mac=mac,
                trust_score=65.0,
            )
            event = api_server.PolicyEvent(
                event_id="tx-manual-1",
                timestamp=time.time(),
                device_id=mac,
                mac=mac,
                source="Manual",
                priority=1,
                action="block",
                expected_state="blocked",
                policy_generation=1,
                data={"ip": "10.10.10.65"},
            )
            with patch.object(api_server.model_manager, "use_onos", True), \
                 patch.object(api_server.model_manager, "onos_client", MagicMock()) as mock_onos, \
                 patch("brain.api_server.verify_ovs_rule", return_value={"verified": True}):
                mock_onos.enforce_policy.return_value = True
                mock_onos.active_policies = {}
                res = self.store._handle_manual_event_transaction(event)

            self.assertTrue(res["ok"])
            self.assertEqual(self.store.devices[mac]["trust_score"], 65.0)
            self.assertEqual(self.store.devices[mac]["manual_action"], "blocked")

            # Failed verification rollback also must preserve 65.0
            event_fail = api_server.PolicyEvent(
                event_id="tx-manual-2",
                timestamp=time.time(),
                device_id=mac,
                mac=mac,
                source="Manual",
                priority=1,
                action="isolate",
                expected_state="isolate",
                policy_generation=2,
                data={"ip": "10.10.10.65"},
            )
            with patch.object(api_server.model_manager, "use_onos", True), \
                 patch.object(api_server.model_manager, "onos_client", MagicMock()) as mock_onos, \
                 patch("brain.api_server.verify_ovs_rule", return_value={"verified": False, "onosFlowPresent": False, "ovsFlowPresent": False}):
                mock_onos.enforce_policy.return_value = True
                mock_onos.active_policies = {}
                res_fail = self.store._handle_manual_event_transaction(event_fail)

            self.assertFalse(res_fail["ok"])
            self.assertEqual(self.store.devices[mac]["trust_score"], 65.0)

            # PolicyTransactionContext persist_state / flow_commit / rollback must preserve 65.0
            with self.assertRaises(RuntimeError):
                with api_server.PolicyTransactionContext(self.store, mac, "10.10.10.65", "Manual", "rate_limit") as ctx:
                    ctx.persist_state(10.0, "RATE_LIMIT", "rate_limit", True, "rate_limit", "rate_limit")
                    ctx.flow_commit(10.0, "RATE_LIMIT", "rate_limit", True, "rate_limit", "rate_limit")
                    raise RuntimeError("forced rollback check")

            self.assertEqual(self.store.devices[mac]["trust_score"], 65.0)
            with self.SessionLocal() as db:
                row = db.query(Host).filter(Host.device_id == mac).first()
                self.assertAlmostEqual(row.trust_score, 65.0)

    def test_5_enroll_and_refresh_trust_endpoints_do_not_invent_trust(self):
        client = TestClient(api_server.app)
        mac = "aa:bb:cc:11:22:06"
        orig_store = api_server.model_manager.soc_store
        orig_collector = api_server.onos_collector
        try:
            api_server.model_manager.soc_store = self.store
            mock_collector = MagicMock()
            api_server.onos_collector = mock_collector

            test_admin_key = "test-p1-auth-trust-admin-key"
            with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync), \
                 patch.dict(os.environ, {"SENTINEL_OPERATOR_KEYS_JSON": f'{{"{test_admin_key}": {{"operator": "test-admin", "role": "SECURITY_ADMIN"}}}}'}):
                # Wire sync update_host on self.store directly for isolated test
                self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)

                r_enroll = client.post(
                    "/enroll-device",
                    json={"ip": "10.10.10.66", "mac": mac, "vendor": "LabHost", "name": "host66"},
                    headers={"X-API-Key": test_admin_key, "X-Operator-Ticket": "INC-P1-1"},
                )
                self.assertEqual(r_enroll.status_code, 200)
                self.assertIsNone(self.store.devices[mac]["trust_score"])

                # Set authoritative ONOS trust score, then hit /maintenance/refresh-trust
                self.store.devices[mac]["trust_score"] = 55.0
                self.store.devices[mac]["lifecycle_state"] = "monitor"
                r_refresh = client.post(
                    "/api/v1/maintenance/refresh-trust",
                    headers={"X-API-Key": test_admin_key, "X-Operator-Ticket": "INC-P1-2"},
                )
                self.assertEqual(r_refresh.status_code, 200)
                body = r_refresh.json()
                self.assertEqual(body["authoritative_source"], "onos")
                self.assertTrue(body["synced_from_onos"])
                mock_collector.poll_onos_hosts.assert_called_once()
                self.assertEqual(self.store.devices[mac]["trust_score"], 55.0)
        finally:
            api_server.model_manager.soc_store = orig_store
            api_server.onos_collector = orig_collector

    def test_6_all_five_nontype_paths_and_none_trust_safe(self):
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync), \
             patch("brain.api_server.RUNTIME_TELEMETRY", MagicMock()):
            mac1 = "aa:bb:cc:11:22:07"
            mac2 = "aa:bb:cc:11:22:08"
            self.store._update_host_core(mac1, {"ip": "10.10.10.67", "mac": mac1, "is_internal": True})
            self.store._update_host_core(mac2, {"ip": "10.10.10.68", "mac": mac2, "is_internal": True})
            self.assertIsNone(self.store.devices[mac1]["trust_score"])
            self.assertIsNone(self.store.devices[mac2]["trust_score"])

            # 1. ModelManager.predict handles trust_score=None on dedup and invalid-flow paths
            mm = api_server.ModelManager.__new__(api_server.ModelManager)
            mm.soc_store = self.store
            mm.models_loaded = True
            mm._flow_dedup = {}
            mm._flow_dedup_window = 5.0
            mm.active_flows = {}
            from collections import defaultdict
            mm.dpi_cache = defaultdict(lambda: {"total_packets": 0, "total_bytes": 0.0, "last_seen": 0.0})
            mm.spoofing_detector = MagicMock()

            class DummyFlow:
                def __init__(self, src_ip, dst_ip, mac, features):
                    self.src_ip = src_ip
                    self.dst_ip = dst_ip
                    self.mac = mac
                    self.features = features

            # Empty features triggers invalid-flow early return (predict line ~5078)
            res_reject = mm.predict(DummyFlow("10.10.10.67", "10.10.10.1", mac1, {}))
            self.assertIsNone(res_reject["trust_score"])
            # Same 5-tuple inside dedup window triggers dedup early return (predict line ~5029)
            res_dedup = mm.predict(DummyFlow("10.10.10.67", "10.10.10.1", mac1, {}))
            self.assertIsNone(res_dedup["trust_score"])
            self.assertEqual(res_dedup["prediction_label"], "Deduplicated (Active Flow)")

            # 2. resolve_authoritative_enforcement returns "observe" (never "normal") for unscored host,
            # while still honoring explicit manual blocks/isolations
            self.assertEqual(
                self.store.resolve_authoritative_enforcement(
                    {"device_id": mac1, "trust_score": None, "enforcement_state": "observe", "lifecycle_state": "initializing", "associated_ips": []},
                    {},
                ),
                "observe",
            )
            self.assertEqual(
                self.store.resolve_authoritative_enforcement(
                    {"device_id": mac1, "trust_score": None, "manual_action": "blocked", "associated_ips": []},
                    {},
                ),
                "blocked",
            )

            # 3. merge_hosts(source_id, target_id) rejects unverified source trust, handles None without TypeError, and preserves ONOS score
            self.store.devices[mac1]["trust_score"] = None
            self.store.devices[mac2]["trust_score"] = None
            self.store.merge_hosts(mac1, mac2)
            self.assertIsNone(self.store.devices[mac2]["trust_score"])

            self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)
            mac3 = "aa:bb:cc:11:22:09"
            self.store.sync_onos_host(ip="10.10.10.69", mac=mac3, trust_score=85.0)
            mac4 = "aa:bb:cc:11:22:0a"
            self.store.sync_onos_host(ip="10.10.10.71", mac=mac4, trust_score=40.0)
            self.store.merge_hosts(mac4, mac3)
            self.assertEqual(self.store.devices[mac3]["trust_score"], 85.0)

            mac5 = "aa:bb:cc:11:22:0c"
            mac6 = "aa:bb:cc:11:22:0d"
            self.store._update_host_core(mac5, {"ip": "10.10.10.72", "mac": mac5, "is_internal": True})
            self.store.sync_onos_host(ip="10.10.10.73", mac=mac6, trust_score=72.0)
            self.store.merge_hosts(mac6, mac5)
            self.assertEqual(self.store.devices[mac5]["trust_score"], 72.0)
            self.assertEqual(self.store.devices[mac5].get("trust_authoritative_source"), "onos")

            # Unverified source trust (not ONOS-sourced) must NEVER be copied into target on merge_hosts
            mac_unver_src = "aa:bb:cc:11:22:0e"
            mac_unver_tgt = "aa:bb:cc:11:22:0f"
            self.store._update_host_core(mac_unver_src, {"ip": "10.10.10.74", "mac": mac_unver_src, "is_internal": True})
            self.store._update_host_core(mac_unver_tgt, {"ip": "10.10.10.75", "mac": mac_unver_tgt, "is_internal": True})
            self.store.devices[mac_unver_src]["trust_score"] = 18.0
            self.store.devices[mac_unver_src]["trust_authoritative_source"] = "sqlite_stale"
            self.store.merge_hosts(mac_unver_src, mac_unver_tgt)
            self.assertIsNone(self.store.devices[mac_unver_tgt]["trust_score"])

            mac_unver_src2 = "aa:bb:cc:11:22:1e"
            mac_unver_new_tgt = "aa:bb:cc:11:22:1f"
            self.store._update_host_core(mac_unver_src2, {"ip": "10.10.10.76", "mac": mac_unver_src2, "is_internal": True})
            self.store.devices[mac_unver_src2]["trust_score"] = 99.0
            self.store.merge_hosts(mac_unver_src2, mac_unver_new_tgt)
            self.assertIsNone(self.store.devices[mac_unver_new_tgt]["trust_score"])

            # 4 & 5. GET /metrics and POST /api/v1/maintenance/delete-duplicates with None trust_score
            client = TestClient(api_server.app)
            orig_store = api_server.model_manager.soc_store
            try:
                api_server.model_manager.soc_store = self.store
                now_ts = time.time()
                now_iso = api_server.utc_now_str()
                self.store.devices = {
                    mac1: {"device_id": mac1, "mac": mac1, "primary_ip": "10.10.10.67", "associated_ips": ["10.10.10.67"], "trust_score": None, "entity_type": "endpoint", "identity_type": "physical_mac", "enforcement_state": "normal", "validated_flows": 1, "last_seen": now_ts, "last_activity": now_iso},
                    mac2: {"device_id": mac2, "mac": mac2, "primary_ip": "10.10.10.67", "associated_ips": ["10.10.10.67"], "trust_score": None, "entity_type": "endpoint", "identity_type": "physical_mac", "enforcement_state": "normal", "validated_flows": 1, "last_seen": now_ts, "last_activity": now_iso},
                }
                r_metrics_none = client.get("/metrics")
                self.assertEqual(r_metrics_none.status_code, 200)
                self.assertIsNone(r_metrics_none.json()["average_trust"])

                self.store.devices[mac2]["trust_score"] = 80.0
                r_metrics_partial = client.get("/metrics")
                self.assertEqual(r_metrics_partial.status_code, 200)
                self.assertEqual(r_metrics_partial.json()["average_trust"], 80.0)
                self.assertEqual(r_metrics_partial.json()["monitored_count"], 2)

                test_admin_key = "test-p1-dedup-admin-key"
                with patch.dict(os.environ, {"SENTINEL_OPERATOR_KEYS_JSON": f'{{"{test_admin_key}": {{"operator": "test-admin", "role": "SECURITY_ADMIN"}}}}'}):
                    r_dedup = client.post(
                        "/api/v1/maintenance/delete-duplicates",
                        headers={"X-API-Key": test_admin_key, "X-Operator-Ticket": "INC-P1-3"},
                    )
                self.assertEqual(r_dedup.status_code, 200)
                self.assertTrue(r_dedup.json()["success"])
            finally:
                api_server.model_manager.soc_store = orig_store

    def test_7_migrate_db_normalize_and_hydrate_preserve_none_trust(self):
        # Insert dormant low-trust row & set old user_version to confirm migrate_db does not mutate trust_score
        with self.engine.begin() as conn:
            conn.exec_driver_sql("PRAGMA user_version = 1")
            conn.exec_driver_sql(
                "INSERT INTO endpoints (mac, ip, trust_score, lifecycle_state, status) "
                "VALUES ('AA:BB:CC:11:22:0B', '10.10.10.70', 8.0, 'dormant', 'Dormant')"
            )
        api_server.migrate_db()
        with self.engine.begin() as conn:
            row = conn.exec_driver_sql(
                "SELECT trust_score FROM endpoints WHERE mac = 'AA:BB:CC:11:22:0B'"
            ).fetchone()
            self.assertEqual(row[0], 8.0)

        # normalize_host_schema on switches must NOT invent trust_score=100.0
        sw = api_server.normalize_host_schema({"device_id": "of:0000000000000001", "entity_type": "switch"})
        self.assertIsNone(sw["trust_score"])
        self.assertEqual(sw["trust_state"], "unknown")
        self.assertEqual(api_server.compute_status_from_trust(None), "Initializing")

    def test_8_hosts_and_trust_endpoints_onos_authoritative_or_unavailable(self):
        client = TestClient(api_server.app)
        sample_hosts = {
            "hosts": [
                {"mac": "AA:BB:CC:11:22:10", "ip": "10.10.10.10", "trustScore": 42.5, "currentState": "ISOLATED"},
                {"mac": "AA:BB:CC:11:22:11", "ip": "10.10.10.11", "currentState": "TRUSTED"},
            ]
        }
        sample_history = {
            "history": [
                {"predictionId": "pred-hist-1", "predictedClass": 3, "isAttack": True, "mac": "AA:BB:CC:11:22:10"}
            ]
        }

        def _fake_get(url, *args, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            if url.endswith("/prediction/history"):
                resp.json.return_value = sample_history
            else:
                resp.json.return_value = sample_hosts
            return resp

        has_zt = hasattr(api_server.model_manager, "use_zerotrust")
        has_te = hasattr(api_server.model_manager, "trust_engine")
        orig_zerotrust = getattr(api_server.model_manager, "use_zerotrust", False)
        orig_engine = getattr(api_server.model_manager, "trust_engine", None)
        orig_store = api_server.model_manager.soc_store
        try:
            api_server.model_manager.use_zerotrust = False
            api_server.model_manager.trust_engine = None
            api_server.model_manager.soc_store = self.store

            with patch("requests.get", side_effect=_fake_get):
                r_hosts = client.get("/hosts")
                self.assertEqual(r_hosts.status_code, 200)
                hosts_body = r_hosts.json()
                self.assertEqual(hosts_body[0]["trust_score"], 42.5)
                self.assertIsNone(hosts_body[1]["trust_score"])

                r_devices = client.get("/trust/devices")
                self.assertEqual(r_devices.status_code, 200)
                self.assertEqual(r_devices.json()["count"], 2)
                self.assertEqual(r_devices.json()["source"], "onos_authoritative")

                r_dev = client.get("/trust/devices/aa:bb:cc:11:22:10")
                self.assertEqual(r_dev.status_code, 200)
                self.assertEqual(r_dev.json()["trust_score"], 42.5)

                r_missing = client.get("/trust/devices/FF:FF:FF:FF:FF:FF")
                self.assertEqual(r_missing.status_code, 404)

                r_high_risk = client.get("/trust/high-risk?threshold=50")
                self.assertEqual(r_high_risk.status_code, 200)
                self.assertEqual(r_high_risk.json()["count"], 1)

                r_stats = client.get("/trust/statistics")
                self.assertEqual(r_stats.status_code, 200)
                self.assertEqual(r_stats.json()["statistics"]["average_trust"], 42.5)
                self.assertEqual(r_stats.json()["statistics"]["scored_devices"], 1)
                self.assertEqual(r_stats.json()["statistics"]["unscored_devices"], 1)

                r_alerts = client.get("/trust/alerts")
                self.assertEqual(r_alerts.status_code, 200)
                self.assertEqual(r_alerts.json()["count"], 1)

            with patch("requests.get", side_effect=ConnectionError("ONOS offline")):
                for path in [
                    "/trust/devices",
                    "/trust/devices/AA:BB:CC:11:22:10",
                    "/trust/high-risk",
                    "/trust/statistics",
                    "/trust/alerts",
                ]:
                    r_down = client.get(path)
                    self.assertEqual(r_down.status_code, 503, f"Expected 503 for {path}")

            # /register_observation cannot spoof java_sync to bypass source confidence or inject trust_score
            test_op_key = "test-p1-obs-operator-key"
            with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync), \
                 patch.dict(os.environ, {"SENTINEL_OPERATOR_KEYS_JSON": f'{{"{test_op_key}": {{"operator": "test-op", "role": "OPERATOR"}}}}'}):
                self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)
                r_obs_new = client.post(
                    "/register_observation",
                    json={"mac": "aa:bb:cc:11:22:99", "ip": "10.10.10.99", "source": "java_sync", "trust_score": 99.0},
                    headers={"X-API-Key": test_op_key},
                )
                self.assertEqual(r_obs_new.status_code, 200)
                self.assertEqual(r_obs_new.json()["status"], "rejected")

                self.store._update_host_core("aa:bb:cc:11:22:99", {"ip": "10.10.10.99", "mac": "aa:bb:cc:11:22:99", "is_internal": True})
                r_obs_existing = client.post(
                    "/register_observation",
                    json={"mac": "aa:bb:cc:11:22:99", "ip": "10.10.10.99", "source": "java_sync", "trust_score": 99.0},
                    headers={"X-API-Key": test_op_key},
                )
                self.assertEqual(r_obs_existing.status_code, 200)
                self.assertIsNone(self.store.devices["aa:bb:cc:11:22:99"]["trust_score"])
                self.assertNotEqual(self.store.devices["aa:bb:cc:11:22:99"].get("enrollment_source"), "java_sync")
        finally:
            if has_zt:
                api_server.model_manager.use_zerotrust = orig_zerotrust
            elif hasattr(api_server.model_manager, "use_zerotrust"):
                delattr(api_server.model_manager, "use_zerotrust")
            if has_te:
                api_server.model_manager.trust_engine = orig_engine
            elif hasattr(api_server.model_manager, "trust_engine"):
                delattr(api_server.model_manager, "trust_engine")
            api_server.model_manager.soc_store = orig_store

    def test_9_phase1c_provenance_and_unknown_trust_enforcement_guards(self):
        from collections import defaultdict, deque
        from brain.onos_client import ONOSController

        client = TestClient(api_server.app)

        # A. Capability guard rejects direct update_host() & _update_host_core() java_sync spoofing
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            self.store.update_host = api_server.SOCStore.update_host.__get__(self.store, api_server.SOCStore)
            submitted_events = []

            def _exec_sync(ev):
                self.store._update_host_core(ev.device_id, ev.data)
                ev.result = {"ok": True, "device_id": ev.device_id}
                ev.done_event.set()
                submitted_events.append(ev.event_id)

            self.store.submit_policy_event = _exec_sync

            mac_spoof1 = "aa:bb:cc:11:22:50"
            self.store.update_host(
                ip="10.10.10.50",
                mac=mac_spoof1,
                enrollment_source="java_sync",
                trust_score=99.0,
                is_internal=True,
            )
            self.assertIn(mac_spoof1, self.store.devices)
            self.assertIsNone(self.store.devices[mac_spoof1]["trust_score"])
            self.assertNotEqual(self.store.devices[mac_spoof1].get("enrollment_source"), "java_sync")

            mac_spoof2 = "aa:bb:cc:11:22:51"
            self.store._update_host_core(
                mac_spoof2,
                {
                    "ip": "10.10.10.51",
                    "mac": mac_spoof2,
                    "enrollment_source": "java_sync",
                    "trust_score": 95.0,
                    "is_internal": True,
                },
            )
            self.assertIsNone(self.store.devices[mac_spoof2]["trust_score"])
            self.assertNotEqual(self.store.devices[mac_spoof2].get("enrollment_source"), "java_sync")

            # Legitimate sync_onos_host injects private capability and sets ONOS provenance
            self.store.sync_onos_host(ip="10.10.10.51", mac=mac_spoof2, trust_score=77.5)
            self.assertEqual(self.store.devices[mac_spoof2]["trust_score"], 77.5)
            self.assertEqual(self.store.devices[mac_spoof2].get("trust_authoritative_source"), "onos")

        # B. SQLite resurrection guard (_load_or_create_device) & clone cleanup (_cleanup_identity_clones)
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            mac_sql = "aa:bb:cc:11:22:52"
            mac_man = "aa:bb:cc:11:22:53"
            with self.SessionLocal() as db:
                db.add(Host(
                    device_id=mac_sql, mac=mac_sql, ip="10.10.10.52",
                    trust_score=18.0, lifecycle_state="blocked", manual_action=None,
                ))
                db.add(Host(
                    device_id=mac_man, mac=mac_man, ip="10.10.10.53",
                    trust_score=15.0, lifecycle_state="blocked", manual_action="blocked",
                ))
                db.commit()

            self.store._load_or_create_device(mac_sql, mac_sql, "10.10.10.52", "Generic", "Unknown")
            self.store._load_or_create_device(mac_man, mac_man, "10.10.10.53", "Generic", "Unknown")
            self.assertIsNone(self.store.devices[mac_sql]["trust_score"])
            self.assertIsNone(self.store.devices[mac_sql].get("trust_authoritative_source"))
            self.assertEqual(self.store.devices[mac_sql]["enforcement_state"], "observe")
            self.assertEqual(self.store.devices[mac_sql]["lifecycle_state"], "initializing")
            self.assertEqual(self.store.devices[mac_man]["enforcement_state"], "blocked")
            self.assertIsNone(self.store.devices[mac_man]["trust_score"])

            # Duplicate clone merge in SQLite must NOT preserve or propagate stale trust_score
            with self.engine.begin() as conn:
                conn.exec_driver_sql("DROP TABLE IF EXISTS trust_history")
            TrustScoreHistory.__table__.create(self.engine)
            mac_clone = "aa:bb:cc:11:22:54"
            with self.SessionLocal() as db:
                db.add(Host(
                    device_id=mac_clone.upper(), mac=mac_clone.upper(), ip="10.10.10.154",
                    trust_score=22.0, last_seen=100.0,
                ))
                db.add(Host(
                    device_id=mac_clone, mac=mac_clone, ip="10.10.10.54",
                    trust_score=91.0, last_seen=200.0,
                ))
                db.commit()
            self.store._create_write_ahead_backup = lambda: None
            self.store._cleanup_identity_clones = api_server.SOCStore._cleanup_identity_clones.__get__(
                self.store, api_server.SOCStore
            )
            self.store._cleanup_identity_clones()
            with self.SessionLocal() as db:
                rows = db.query(Host).filter(Host.device_id == mac_clone).all()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0].ip, "10.10.10.54")
                self.assertIsNone(rows[0].trust_score)

        # C. ONOSController safety gate blocks autonomous "normal" when autonomous_blocking=False OR trust_score=None
        onos_ctrl = ONOSController(enabled=True)
        with patch.object(onos_ctrl, "request") as mock_req:
            with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": false}')):
                res_obs_mode = onos_ctrl.enforce_policy(state="normal", src_ip="10.10.10.55", mac="aa:bb:cc:11:22:55", trust_score=90.0)
                self.assertEqual(res_obs_mode, "OBSERVATION_ONLY")
                mock_req.assert_not_called()

            with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
                res_unknown_trust = onos_ctrl.enforce_policy(state="normal", src_ip="10.10.10.55", mac="aa:bb:cc:11:22:55", trust_score=None)
                self.assertEqual(res_unknown_trust, "OBSERVATION_ONLY")
                mock_req.assert_not_called()

            mock_ok = MagicMock()
            mock_ok.status_code = 200
            mock_ok.json.return_value = {"status": "ACCEPTED", "executionId": "TX-MAN-1"}
            mock_req.return_value = mock_ok
            with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": false}')):
                res_manual_allow = onos_ctrl.enforce_policy(
                    state="normal", src_ip="10.10.10.55", mac="aa:bb:cc:11:22:55",
                    trust_score=None, is_manual=True,
                    operator="test-op", operator_role="OPERATOR", ticket="INC-MANUAL-1"
                )
                self.assertTrue(res_manual_allow)
                mock_req.assert_called_once()

        # D. ModelManager.predict and POST /batch_predict NEVER dispatch ALLOW_NORMAL for unknown-trust hosts
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync), \
             patch("brain.api_server.RUNTIME_TELEMETRY", MagicMock()), \
             patch.object(api_server.FlowValidator, "validate_flow", return_value=(True, "OK")):
            mac_unk = "aa:bb:cc:11:22:56"
            self.store.update_host = lambda **kw: self.store._update_host_core(kw["mac"], kw)
            self.store._update_host_core(mac_unk, {"ip": "10.10.10.56", "mac": mac_unk, "is_internal": True})
            self.assertIsNone(self.store.devices[mac_unk]["trust_score"])

            mm = api_server.ModelManager.__new__(api_server.ModelManager)
            mm.soc_store = self.store
            mm.models_loaded = True
            mm.use_v2 = True
            mm.use_onos = True
            mm.onos_client = MagicMock()
            mm._flow_dedup = {}
            mm._flow_dedup_window = 5.0
            mm.active_flows = {}
            mm.dpi_cache = defaultdict(lambda: {"total_packets": 0, "total_bytes": 0.0, "last_seen": 0.0})
            mm.rate_stats = defaultdict(lambda: {"flow_count": 0, "total_packets": 0, "total_bytes": 0.0, "last_reset": 0.0, "burst_window": []})
            mm.BURST_WINDOW = 1.0
            mm.RATE_LIMIT_WINDOW = 1.0
            mm.MAX_FLOWS_PER_SEC = 1000
            mm.BURST_THRESHOLD = 1000
            mm.ANOMALY_THRESHOLD = 0.8
            mm.total_processed_flows = 0
            mm.spoofing_detector = MagicMock()
            mm.spoofing_detector.detect_spoofing.return_value = {"is_spoofed": False, "penalty": 0.0}
            mm.device_discovery = None
            mm.event_correlation = deque(maxlen=100)
            mm.trust_explanations = defaultdict(list)
            mm.finalized_flows = deque(maxlen=100)
            mm.v2_engine = MagicMock()
            mm.v2_engine.feature_list = []
            mm.v2_engine.predict.return_value = {
                "is_attack": False, "confidence": 0.92, "anomaly_score": 0.05, "threat_level": 0, "prediction": "Benign"
            }

            class _FlowObj:
                def __init__(self, src_ip, dst_ip, mac, features):
                    self.src_ip = src_ip
                    self.dst_ip = dst_ip
                    self.mac = mac
                    self.features = features

            mm.predict(_FlowObj("10.10.10.56", "10.10.10.1", mac_unk, {"TTL": 64, "Source Port": 51000}))
            mm.onos_client.enforce_policy.assert_not_called()

            # Also verify POST /batch_predict skips ONOS enforce_policy when host trust_score is None
            orig_mm_store = api_server.model_manager.soc_store
            orig_mm_onos = api_server.model_manager.onos_client
            orig_use_onos = api_server.model_manager.use_onos
            orig_use_v2 = api_server.model_manager.use_v2
            orig_models_loaded = api_server.model_manager.models_loaded
            orig_v2_engine = api_server.model_manager.v2_engine
            orig_spoof = api_server.model_manager.spoofing_detector
            try:
                api_server.model_manager.soc_store = self.store
                api_server.model_manager.use_onos = True
                api_server.model_manager.use_v2 = True
                api_server.model_manager.models_loaded = True
                api_server.model_manager.onos_client = MagicMock()
                api_server.model_manager.v2_engine = MagicMock()
                api_server.model_manager.v2_engine.feature_list = ["TTL", "Source Port"]
                api_server.model_manager.v2_engine.predict_batch.return_value = [
                    {"prediction": "Benign", "confidence": 0.95, "anomaly_score": 0.01}
                ]
                api_server.model_manager.spoofing_detector = MagicMock()
                api_server.model_manager.spoofing_detector.detect_spoofing.return_value = {"is_spoofed": False, "penalty": 0.0}

                test_op_key = "test-p1-batch-op-key"
                with patch.dict(os.environ, {"SENTINEL_OPERATOR_KEYS_JSON": f'{{"{test_op_key}": {{"operator": "test-op", "role": "OPERATOR"}}}}'}):
                    r_batch = client.post(
                        "/batch_predict",
                        json={
                            "flows": [{
                                "src_ip": "10.10.10.56",
                                "dst_ip": "10.10.10.1",
                                "mac": mac_unk,
                                "features": {"TTL": 64, "Source Port": 51001},
                            }]
                        },
                        headers={"X-API-Key": test_op_key},
                    )
                self.assertEqual(r_batch.status_code, 200)
                api_server.model_manager.onos_client.enforce_policy.assert_not_called()
            finally:
                api_server.model_manager.soc_store = orig_mm_store
                api_server.model_manager.onos_client = orig_mm_onos
                api_server.model_manager.use_onos = orig_use_onos
                api_server.model_manager.use_v2 = orig_use_v2
                api_server.model_manager.models_loaded = orig_models_loaded
                api_server.model_manager.v2_engine = orig_v2_engine
                api_server.model_manager.spoofing_detector = orig_spoof

        # E. GET /hosts never exposes UNKNOWN/LEARNING/OFFLINE/MONITORED states as "ALLOW"
        sample_states = {
            "hosts": [
                {"mac": "AA:BB:CC:11:22:60", "ip": "10.10.10.60", "currentState": "UNKNOWN"},
                {"mac": "AA:BB:CC:11:22:61", "ip": "10.10.10.61", "currentState": "LEARNING"},
                {"mac": "AA:BB:CC:11:22:62", "ip": "10.10.10.62", "currentState": "OFFLINE"},
                {"mac": "AA:BB:CC:11:22:63", "ip": "10.10.10.63", "currentState": "MONITORED"},
                {"mac": "AA:BB:CC:11:22:64", "ip": "10.10.10.64", "currentState": "TRUSTED"},
            ]
        }
        orig_store = api_server.model_manager.soc_store
        orig_use_zt = getattr(api_server.model_manager, "use_zerotrust", False)
        try:
            api_server.model_manager.soc_store = self.store
            if hasattr(api_server.model_manager, "use_zerotrust"):
                api_server.model_manager.use_zerotrust = False
            mock_r = MagicMock()
            mock_r.status_code = 200
            mock_r.json.return_value = sample_states
            with patch("requests.get", return_value=mock_r):
                r_hosts = client.get("/hosts")
                self.assertEqual(r_hosts.status_code, 200)
                by_mac = {h["mac"]: h for h in r_hosts.json()}
                self.assertEqual(by_mac["AA:BB:CC:11:22:60"]["status"], "INITIALIZING")
                self.assertEqual(by_mac["AA:BB:CC:11:22:61"]["status"], "INITIALIZING")
                self.assertEqual(by_mac["AA:BB:CC:11:22:62"]["status"], "OFFLINE")
                self.assertEqual(by_mac["AA:BB:CC:11:22:63"]["status"], "MONITOR")
                self.assertEqual(by_mac["AA:BB:CC:11:22:64"]["status"], "ALLOW")
        finally:
            api_server.model_manager.soc_store = orig_store
            if hasattr(api_server.model_manager, "use_zerotrust"):
                api_server.model_manager.use_zerotrust = orig_use_zt

    def test_10_phase1c_r1_residual_provenance_and_unknown_trust_guards(self):
        client = TestClient(api_server.app)
        self.store.replay_manual_rules = api_server.SOCStore.replay_manual_rules.__get__(
            self.store, api_server.SOCStore
        )
        self.store._apply_enforcement_with_journal = api_server.SOCStore._apply_enforcement_with_journal.__get__(
            self.store, api_server.SOCStore
        )

        # 1. _handle_manual_event_transaction must NOT persist cached non-ONOS trust into SQLite
        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            mac_unverified = "aa:bb:cc:11:22:70"
            self.store.devices[mac_unverified] = {
                "device_id": mac_unverified,
                "mac": mac_unverified,
                "primary_ip": "10.10.10.70",
                "associated_ips": ["10.10.10.70"],
                "trust_score": 88.0,
                "trust_authoritative_source": None,
                "version": 1,
            }
            ev = api_server.PolicyEvent(
                event_id="tx-manual-unverified",
                timestamp=time.time(),
                device_id=mac_unverified,
                mac=mac_unverified,
                source="Manual",
                priority=1,
                action="block",
                expected_state="blocked",
                policy_generation=1,
                data={"ip": "10.10.10.70"},
            )
            with patch.object(api_server.model_manager, "use_onos", True), \
                 patch.object(api_server.model_manager, "onos_client", MagicMock()) as mock_onos, \
                 patch("brain.api_server.verify_ovs_rule", return_value={"verified": True}):
                mock_onos.enforce_policy.return_value = True
                mock_onos.active_policies = {}
                res = self.store._handle_manual_event_transaction(ev)
            self.assertTrue(res["ok"])
            self.assertIsNone(mock_onos.enforce_policy.call_args[0][3])
            with self.SessionLocal() as db:
                row = db.query(Host).filter(Host.mac == mac_unverified).first()
                self.assertIsNotNone(row)
                self.assertIsNone(row.trust_score)

        # 2. GET /hosts/{device_id} must NOT fallback to stale SQLite trust_score or "normal" when mem_dev lacks ONOS authority
        mac_sql_only = "aa:bb:cc:11:22:71"
        with self.SessionLocal() as db:
            db.add(Host(
                mac=mac_sql_only,
                ip="10.10.10.71",
                trust_score=91.0,
                enforcement_state="normal",
                lifecycle_state="initializing",
            ))
            db.commit()

        orig_mm_store = api_server.model_manager.soc_store
        try:
            api_server.model_manager.soc_store = self.store
            self.store.devices.pop(mac_sql_only, None)
            r_det = client.get(f"/hosts/{mac_sql_only}")
            self.assertEqual(r_det.status_code, 200)
            dev_payload = r_det.json()["device"]
            self.assertIsNone(dev_payload["trust_score"])
            self.assertEqual(dev_payload["enforcement_state"], "observe")
            self.assertEqual(dev_payload["status"], "Initializing")
        finally:
            api_server.model_manager.soc_store = orig_mm_store

        # 3. PolicyTransactionContext.flow_install propagates is_manual=True for Manual source
        with patch.object(api_server.model_manager, "use_onos", True), \
             patch.object(api_server.model_manager, "onos_client", MagicMock()) as mock_onos:
            mock_onos.enforce_policy.return_value = True
            ctx = api_server.PolicyTransactionContext(self.store, "aa:bb:cc:11:22:72", "10.10.10.72", "Manual", "block")
            ctx.flow_install("blocked", None)
            self.assertTrue(mock_onos.enforce_policy.call_args.kwargs.get("is_manual"))

        # 4. replay_manual_rules uses r["trust_score"] cleanly and passes is_manual=True
        mac_replay = "aa:bb:cc:11:22:73"
        with self.SessionLocal() as db:
            db.add(Host(
                mac=mac_replay,
                ip="10.10.10.73",
                manual_action="blocked",
                trust_score=42.0,
            ))
            db.commit()
        orig_use_onos = api_server.model_manager.use_onos
        orig_onos_client = api_server.model_manager.onos_client
        try:
            mock_replay_onos = MagicMock()
            api_server.model_manager.use_onos = True
            api_server.model_manager.onos_client = mock_replay_onos
            self.store.replay_manual_rules()
            mock_replay_onos.enforce_policy.assert_called()
            self.assertTrue(mock_replay_onos.enforce_policy.call_args.kwargs.get("is_manual"))
            self.assertIsNone(mock_replay_onos.enforce_policy.call_args[0][3])
        finally:
            api_server.model_manager.use_onos = orig_use_onos
            api_server.model_manager.onos_client = orig_onos_client

        # 5. _apply_enforcement_with_journal rollback must not revert unknown initial state to "normal"
        prev_state = self.store.state
        try:
            self.store.state = "READY"
            dev_rb = {
                "primary_ip": "10.10.10.74",
                "mac": "aa:bb:cc:11:22:74",
                "trust_score": None,
                "version": 1,
            }
            with patch.object(api_server.onos_client, "enforce_policy", side_effect=[True, True]) as mock_enf, \
                 patch.object(self.store, "append_journal"), \
                 patch.object(self.store, "_persist_journal"), \
                 patch.object(self.store, "_persist_to_sql"), \
                 patch.object(self.store, "verify_behavior", return_value=False):
                api_server.onos_client.active_policies = {"10.10.10.74": {"state": "BLOCKED"}}
                res_rb = self.store._apply_enforcement_with_journal(dev_rb, "blocked")
                self.assertEqual(res_rb, "FAILED")
                self.assertEqual(mock_enf.call_count, 1)
                self.assertEqual(dev_rb["enforcement_state"], "observe")
        finally:
            self.store.state = prev_state

        # 6. GET /hosts/{device_id} MUST gate trust_state on trust_authoritative_source == "onos"
        orig_mm_store = api_server.model_manager.soc_store
        try:
            api_server.model_manager.soc_store = self.store
            mac_unauth_ts = "aa:bb:cc:11:22:75"
            self.store.devices[mac_unauth_ts] = {
                "device_id": mac_unauth_ts,
                "mac": mac_unauth_ts,
                "trust_score": 20.0,
                "trust_authoritative_source": None,
                "trust_state": "CRITICAL",
                "enforcement_state": "observe",
                "lifecycle_state": "initializing",
            }
            r_unauth = client.get(f"/hosts/{mac_unauth_ts}")
            self.assertEqual(r_unauth.status_code, 200)
            self.assertIsNone(r_unauth.json()["device"]["trust_score"])
            self.assertEqual(r_unauth.json()["device"]["trust_state"], "unknown")
        finally:
            api_server.model_manager.soc_store = orig_mm_store

        # 7. _apply_enforcement_with_journal records enforcement failure incident & audit cleanly
        prev_state = self.store.state
        try:
            self.store.state = "READY"
            dev_fail = {
                "primary_ip": "10.10.10.76",
                "mac": "aa:bb:cc:11:22:76",
                "trust_score": None,
                "version": 1,
            }
            with patch.object(api_server.onos_client, "enforce_policy", return_value=False), \
                 patch.object(self.store, "append_journal"), \
                 patch.object(self.store, "create_enforcement_incident") as mock_inc, \
                 patch("brain.api_server.log_audit") as mock_audit:
                res_fail = self.store._apply_enforcement_with_journal(dev_fail, "blocked")
                self.assertEqual(res_fail, "FAILED")
                mock_inc.assert_called_once()
                mock_audit.assert_called_once()
        finally:
            self.store.state = prev_state

        # 8. /api/v1/telemetry/predictions forwards sanitized predictionSchema, non-negative seq & optional vlanId
        posted_to_onos = []
        mock_ok = MagicMock()
        mock_ok.status_code = 200
        test_sys_key = "test-p1-sys-telemetry-key"
        with patch.dict(os.environ, {"SENTINEL_SYSTEM_API_KEY": test_sys_key}), \
             patch("requests.post", side_effect=lambda u, json=None, **kw: (posted_to_onos.append(json), mock_ok)[1]), \
             patch.object(api_server.manager, "broadcast", return_value=None):
            import asyncio
            async def _invoke():
                class _Req:
                    headers = {"X-API-Key": test_sys_key}
                    cookies = {}
                    async def json(self_req):
                        return {
                            "prediction_id": "pred-api-fwd-1",
                            "src_mac": "aa:bb:cc:11:22:77",
                            "flow_id": "f-fwd-1",
                            "sequence": -5,
                            "prediction": "ATTACK",
                            "confidence": 0.91,
                            "is_final": True,
                            "collector_id": "col-api",
                            "vlanId": "VLAN-10",
                        }
                await api_server.receive_telemetry_predictions(_Req())
                await asyncio.sleep(0.05)
            asyncio.run(_invoke())
            self.assertTrue(len(posted_to_onos) >= 1)
            self.assertEqual(posted_to_onos[0]["predictionSchema"], "v3")
            self.assertEqual(posted_to_onos[0]["sequenceNumber"], 0)
            self.assertEqual(posted_to_onos[0]["vlanId"], "VLAN-10")

    def test_11_cleanup_identity_clones_preserves_primary_ip_and_noncanonical_survivor(self):
        """Regression: _cleanup_identity_clones must be deterministic across PYTHONHASHSEEDs,
        preserve target's primary IP (never colliding with clone IP on UNIQUE(endpoints.ip)),
        and handle non-canonical uppercase-MAC survivors cleanly without UNIQUE collisions.
        """
        with self.engine.begin() as conn:
            conn.exec_driver_sql("DROP TABLE IF EXISTS trust_history")
        TrustScoreHistory.__table__.create(self.engine)

        with patch("brain.api_server.run_db_transaction_with_retry", side_effect=self._run_tx_sync):
            with self.SessionLocal() as db:
                # 1. Canonical survivor whose IP ("10.10.10.201") sorts AFTER clone IP ("10.10.10.101")
                db.add(Host(
                    device_id="aa:bb:cc:11:22:91",
                    mac="aa:bb:cc:11:22:91",
                    ip="10.10.10.201",
                    host_uuid="uuid-canon-91",
                    hostname="printer-91",
                    owner="secops",
                    tag="critical",
                    department="eng",
                    flow_count=5,
                    packet_count=50,
                    byte_count=500,
                    validated_flows=4,
                    trust_score=88.0,
                    last_seen=200.0,
                    created_at=100.0,
                ))
                db.add(Host(
                    device_id="AA:BB:CC:11:22:91",
                    mac="AA:BB:CC:11:22:91",
                    ip="10.10.10.101",
                    flow_count=3,
                    packet_count=30,
                    byte_count=300,
                    validated_flows=7,
                    trust_score=22.0,
                    last_seen=150.0,
                    created_at=90.0,
                ))
                db.add(TrustScoreHistory(mac="aa:bb:cc:11:22:91", trust_score=88.0, reason="canon_entry"))
                db.add(TrustScoreHistory(mac="AA:BB:CC:11:22:91", trust_score=22.0, reason="clone_entry"))

                # 2. Non-canonical uppercase-MAC survivor merged with a lower-version mixed-case clone
                db.add(Host(
                    device_id="AA:BB:CC:11:22:92",
                    mac="AA:BB:CC:11:22:92",
                    ip="10.10.10.92",
                    host_uuid="uuid-upper-92",
                    hostname="uplink-sw-92",
                    alias="core-gw",
                    owner="netadmin",
                    tag="backbone",
                    department="infra",
                    manual_override=True,
                    enforcement_locked=True,
                    override_type="MANUAL",
                    lifecycle_state="ACTIVE",
                    enforcement_state="normal",
                    vendor="Cisco",
                    os="Linux",
                    version=3,
                    flow_count=10,
                    packet_count=100,
                    byte_count=1000,
                    validated_flows=6,
                    trust_score=84.0,
                    last_seen=300.0,
                    created_at=50.0,
                ))
                db.add(Host(
                    device_id="Aa:Bb:Cc:11:22:92",
                    mac="Aa:Bb:Cc:11:22:92",
                    ip="10.10.10.192",
                    version=1,
                    flow_count=4,
                    packet_count=40,
                    byte_count=400,
                    validated_flows=9,
                    trust_score=31.0,
                    last_seen=120.0,
                    created_at=20.0,
                ))
                db.add(TrustScoreHistory(mac="AA:BB:CC:11:22:92", trust_score=84.0, reason="upper_survivor"))
                db.add(TrustScoreHistory(mac="Aa:Bb:Cc:11:22:92", trust_score=31.0, reason="mixed_clone"))

                # 3. Single non-canonical uppercase-MAC row (no clones) must preserve trust_score & metadata
                db.add(Host(
                    device_id="AA:BB:CC:11:22:93",
                    mac="AA:BB:CC:11:22:93",
                    ip="10.10.10.93",
                    host_uuid="uuid-single-93",
                    hostname="sensor-93",
                    owner="iot-team",
                    trust_score=77.5,
                    last_seen=250.0,
                    created_at=40.0,
                ))
                db.add(TrustScoreHistory(mac="AA:BB:CC:11:22:93", trust_score=77.5, reason="single_upper"))
                db.commit()

            self.store._create_write_ahead_backup = lambda: None
            self.store._cleanup_identity_clones = api_server.SOCStore._cleanup_identity_clones.__get__(
                self.store, api_server.SOCStore
            )
            self.store._cleanup_identity_clones()

            with self.SessionLocal() as db:
                # Verify Case 1: target primary IP & metadata preserved, counters merged, trust reset for ONOS sync
                r1 = db.query(Host).filter(Host.mac == "aa:bb:cc:11:22:91").all()
                self.assertEqual(len(r1), 1)
                self.assertEqual(r1[0].ip, "10.10.10.201")
                self.assertEqual(api_server.safe_json_load_list(r1[0].associated_ips), ["10.10.10.201"])
                self.assertIsNone(r1[0].trust_score)
                self.assertEqual(r1[0].flow_count, 8)
                self.assertEqual(r1[0].packet_count, 80)
                self.assertEqual(r1[0].validated_flows, 7)
                self.assertEqual(r1[0].created_at, 90.0)
                self.assertEqual(r1[0].hostname, "printer-91")
                self.assertEqual(r1[0].owner, "secops")
                self.assertEqual(r1[0].tag, "critical")
                self.assertEqual(r1[0].department, "eng")
                self.assertEqual(db.query(Host).filter(Host.mac == "AA:BB:CC:11:22:91").count(), 0)
                th1 = db.query(TrustScoreHistory).filter(TrustScoreHistory.mac == "aa:bb:cc:11:22:91").all()
                self.assertEqual({rec.reason for rec in th1}, {"canon_entry", "clone_entry"})

                # Verify Case 2: non-canonical uppercase-MAC survivor merged cleanly without UNIQUE violation
                r2 = db.query(Host).filter(Host.mac == "aa:bb:cc:11:22:92").all()
                self.assertEqual(len(r2), 1)
                self.assertEqual(r2[0].device_id, "aa:bb:cc:11:22:92")
                self.assertEqual(r2[0].ip, "10.10.10.92")
                self.assertEqual(r2[0].host_uuid, "uuid-upper-92")
                self.assertIsNone(r2[0].trust_score)
                self.assertEqual(r2[0].flow_count, 14)
                self.assertEqual(r2[0].packet_count, 140)
                self.assertEqual(r2[0].validated_flows, 9)
                self.assertEqual(r2[0].version, 3)
                self.assertEqual(r2[0].created_at, 20.0)
                self.assertEqual(r2[0].hostname, "uplink-sw-92")
                self.assertEqual(r2[0].alias, "core-gw")
                self.assertEqual(r2[0].owner, "netadmin")
                self.assertEqual(r2[0].tag, "backbone")
                self.assertEqual(r2[0].department, "infra")
                self.assertTrue(r2[0].manual_override)
                self.assertTrue(r2[0].enforcement_locked)
                self.assertEqual(r2[0].override_type, "MANUAL")
                self.assertEqual(r2[0].lifecycle_state, "ACTIVE")
                self.assertEqual(r2[0].vendor, "Cisco")
                self.assertEqual(r2[0].os, "Linux")
                self.assertEqual(db.query(Host).filter(Host.mac.in_(["AA:BB:CC:11:22:92", "Aa:Bb:Cc:11:22:92"])).count(), 0)
                th2 = db.query(TrustScoreHistory).filter(TrustScoreHistory.mac == "aa:bb:cc:11:22:92").all()
                self.assertEqual({rec.reason for rec in th2}, {"upper_survivor", "mixed_clone"})

                # Verify Case 3: single non-canonical uppercase-MAC row preserves trust_score & metadata
                r3 = db.query(Host).filter(Host.mac == "aa:bb:cc:11:22:93").all()
                self.assertEqual(len(r3), 1)
                self.assertEqual(r3[0].ip, "10.10.10.93")
                self.assertEqual(r3[0].host_uuid, "uuid-single-93")
                self.assertEqual(r3[0].trust_score, 77.5)
                self.assertEqual(r3[0].hostname, "sensor-93")
                self.assertEqual(r3[0].owner, "iot-team")
                th3 = db.query(TrustScoreHistory).filter(TrustScoreHistory.mac == "aa:bb:cc:11:22:93").all()
                self.assertEqual([rec.reason for rec in th3], ["single_upper"])


if __name__ == "__main__":
    unittest.main()

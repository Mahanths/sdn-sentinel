import os
import sys
import time
import unittest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import brain.api_server as api_server
from brain.onos_telemetry import ONOSTelemetryCollector
from brain.traffic_agent import FlowAggregator
from scapy.all import Ether, IP, TCP

client = TestClient(api_server.app)


class TestApiAndTrafficFixes(unittest.TestCase):
    def setUp(self):
        api_server.RUNTIME_TELEMETRY.latest_telemetry_sequence = -1
        api_server.RUNTIME_TELEMETRY.publish_failures = 0
        api_server.RUNTIME_TELEMETRY.prediction_events.clear()

    def test_receive_telemetry_metrics_copies_publish_failures(self):
        import secrets
        sys_key = f"test-sys-{secrets.token_hex(8)}"
        # Negative checks: missing / invalid telemetry credentials must fail closed (401)
        self.assertEqual(client.post("/api/v1/telemetry/metrics", json={"sequence": 5}).status_code, 401)
        self.assertEqual(
            client.post("/api/v1/telemetry/metrics", json={"sequence": 5}, headers={"X-API-Key": "invalid-sys-key"}).status_code,
            401,
        )

        with patch.dict(os.environ, {"SENTINEL_SYSTEM_API_KEY": sys_key}):
            resp = client.post("/api/v1/telemetry/metrics", json={
                "sequence": 5,
                "packets_captured": 1000,
                "packets_dropped": 2,
                "flows_created": 250,
                "flows_evaluated": 240,
                "predictions": 180,
                "publish_failures": 60,
            }, headers={"X-API-Key": sys_key})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], "success")
            self.assertEqual(api_server.RUNTIME_TELEMETRY.publish_failures, 60)

            # Agent restart (seq=1) must reset stale sequence check cleanly
            resp_reset = client.post("/api/v1/telemetry/metrics", json={
                "sequence": 1,
                "packets_captured": 10,
                "predictions": 3,
                "publish_failures": 1,
            }, headers={"X-API-Key": sys_key})
            self.assertEqual(resp_reset.status_code, 200)
            self.assertEqual(resp_reset.json()["status"], "success")
            self.assertEqual(api_server.RUNTIME_TELEMETRY.publish_failures, 1)

    def test_broken_endpoints_return_200_cleanly(self):
        # 1. /telemetry/engine_health (labeled Prometheus Counter bug)
        r_health = client.get("/telemetry/engine_health")
        self.assertEqual(r_health.status_code, 200)
        self.assertIn("packet_processing_rate", r_health.json())

        # 2. /sdn/telemetry (missing ONOSTelemetryCollector.get_status)
        prev_collector = api_server.onos_collector
        try:
            collector = ONOSTelemetryCollector()
            collector.connected = True
            collector.running = True
            api_server.onos_collector = collector
            r_sdn = client.get("/sdn/telemetry")
            self.assertEqual(r_sdn.status_code, 200)
            self.assertTrue(r_sdn.json()["connected"])
        finally:
            api_server.onos_collector = prev_collector

        # 3. /telemetry/active_flows (0-byte or missing SQLite flows table -> fallback without error)
        r_active = client.get("/telemetry/active_flows")
        self.assertEqual(r_active.status_code, 200)
        self.assertNotIn("error", r_active.json())

    def test_agent_status_treats_permission_error_as_alive(self):
        with patch("brain.api_server.os.path.exists", return_value=True), \
             patch("builtins.open", unittest.mock.mock_open(read_data="999999")), \
             patch("brain.api_server.os.kill", side_effect=PermissionError("Operation not permitted")):
            r = client.get("/telemetry/agent_status")
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.json()["agent_alive"])

    def test_receive_telemetry_predictions_feeds_flows_without_onos_double_post(self):
        import secrets
        sys_key = f"test-sys-{secrets.token_hex(8)}"
        pred_body = {
            "prediction_id": "pred-rt-1",
            "flow_id": "10.10.10.140:50000-23.35.2.54:443-6",
            "sequence": 42,
            "timestamp": int(time.time() * 1000),
            "src_ip": "10.10.10.140",
            "src_port": 50000,
            "dst_ip": "23.35.2.54",
            "dst_port": 443,
            "protocol": "6",
            "mac": "24:6a:0e:dd:dd:d1",
            "prediction": "BENIGN",
            "confidence": 0.05,
            "if_score": 0.14,
            "feature_count": 40,
            "features": {},
            "is_final": True,
            "forward_to_onos": False,
        }
        self.assertEqual(client.post("/api/v1/telemetry/predictions", json=pred_body).status_code, 401)
        self.assertEqual(
            client.post("/api/v1/telemetry/predictions", json=pred_body, headers={"X-API-Key": "wrong-key"}).status_code,
            401,
        )

        with patch.dict(os.environ, {"SENTINEL_SYSTEM_API_KEY": sys_key}), \
             patch("requests.get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.json.return_value = {"history": []}
            mock_get.return_value = mock_resp

            r_post = client.post(
                "/api/v1/telemetry/predictions",
                json=pred_body,
                headers={"X-API-Key": sys_key},
            )
            self.assertEqual(r_post.status_code, 200)

            r_flows = client.get("/flows")
            self.assertEqual(r_flows.status_code, 200)
            flows = r_flows.json()["flows"]
            self.assertEqual(len(flows), 1)
            self.assertEqual(flows[0]["prediction_id"], "pred-rt-1")
            self.assertEqual(flows[0]["mac"], "24:6a:0e:dd:dd:d1")

    def test_apply_enforcement_with_journal_does_not_throw_unbound_local_error(self):
        store = api_server.model_manager.soc_store
        prev_state = store.state
        try:
            store.state = "READY"
            dev = {"primary_ip": "10.10.10.254", "mac": "50:d4:f7:72:be:cd"}
            # Protected MAC -> safely returns None instead of UnboundLocalError
            with patch.object(store, "append_journal"), patch.object(store, "_persist_journal"), patch.object(store, "_persist_to_sql"):
                res = store._apply_enforcement_with_journal(dev, "blocked")
                self.assertIsNone(res)

                dev2 = {"primary_ip": "10.10.10.199", "mac": "aa:bb:cc:dd:ee:01", "version": 1}
                with patch.object(api_server.onos_client, "enforce_policy", return_value="OBSERVATION_ONLY"):
                    res2 = store._apply_enforcement_with_journal(dev2, "blocked")
                    self.assertEqual(res2, "OBSERVATION_ONLY")
        finally:
            store.state = prev_state

    def test_traffic_agent_evicts_expired_flows_and_ignores_external_mac(self):
        agg = FlowAggregator(flow_timeout=5.0, max_flows=3, max_batch_size=2)
        p1 = Ether(src="6e:8c:20:2a:6f:11", dst="24:6a:0e:dd:dd:d1") / IP(src="8.8.8.8", dst="10.10.10.140") / TCP(sport=443, dport=50001)
        agg.process_packet(p1)
        f = next(iter(agg.flows.values()))
        # External src_ip 8.8.8.8 must NOT inherit gateway MAC 6e:8c:20:2a:6f:11
        self.assertIsNone(f["src_mac"])
        self.assertEqual(f["dst_mac"], "24:6a:0e:dd:dd:d1")

        # Age existing flow and insert 4 new flows -> expired + max_flows cap keeps <=3
        f["last_time"] -= 20.0
        for port in range(50002, 50006):
            p = Ether(src="24:6a:0e:dd:dd:d1", dst="6e:8c:20:2a:6f:11") / IP(src="10.10.10.140", dst="1.1.1.1") / TCP(sport=port, dport=443)
            agg.process_packet(p)
        agg.prune_expired_flows()
        self.assertLessEqual(len(agg.flows), 3)
        self.assertGreaterEqual(agg.evicted_flows, 1)


if __name__ == "__main__":
    unittest.main()

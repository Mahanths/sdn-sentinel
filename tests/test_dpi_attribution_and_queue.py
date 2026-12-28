import ipaddress
import os
import queue
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from brain.live_inference import FEATURES_SCHEMA
from brain.telemetry_agent import (
    ExtractThread,
    PublisherThread,
    TelemetryMetrics,
    resolve_flow_attribution,
    update_mac_cache,
)
from brain.unified_feature_extractor import PacketRecord


def _make_config(shadow=False, tmpdir="/tmp"):
    cfg = MagicMock()
    cfg.idle_timeout = 5.0
    cfg.max_duration = 120.0
    cfg.max_packets = 1000
    cfg.pcap = None
    cfg.onos_url = "http://localhost:8181"
    cfg.onos_user = "onos"
    cfg.onos_password = "rocks"
    cfg.shadow_mode = shadow
    cfg.csv_out = None
    cfg.shadow_log_path = os.path.join(tmpdir, "shadow_preds.jsonl")
    cfg.sequence_file = os.path.join(tmpdir, "seq.txt")
    cfg.failed_log_path = os.path.join(tmpdir, "failed.jsonl")
    cfg.mac_reject_cooldown_sec = 15.0
    cfg.forward_dashboard_events = False
    cfg.monitored_nets = [ipaddress.ip_network("10.10.10.0/24"), ipaddress.ip_network("10.0.0.0/24")]
    cfg.gateway_ips = {"10.10.10.1", "10.0.0.1"}
    cfg.gateway_macs = {"6e:8c:20:2a:6f:11"}
    return cfg


def _pkt(ts, src_ip, dst_ip, sport=443, dport=58367, proto=6):
    return PacketRecord(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=proto,
        src_port=sport,
        dst_port=dport,
        packet_length=120,
        ip_header_length=20,
        transport_header_length=20,
        tcp_flags=0x18,
        tcp_window=1024,
        ttl=64,
    )


class TestDpiAttributionAndQueueing(unittest.TestCase):
    def test_t1_inbound_external_flow_never_poisons_mac_cache_and_preserves_responder_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(tmpdir=tmp)
            metrics = TelemetryMetrics()
            q_pkt = queue.Queue()
            q_inf = queue.Queue()
            ext = ExtractThread(cfg, metrics, q_pkt, q_inf)

            # Packet 1: External -> Internal via gateway MAC as eth.src and endpoint MAC as eth.dst
            p1 = _pkt(1000.0, "23.35.2.54", "10.10.10.140", sport=443, dport=58367)
            # Packet 2: Internal outbound reply as last packet
            p2 = _pkt(1000.5, "10.10.10.140", "23.35.2.54", sport=58367, dport=443)

            update_mac_cache(p1, "6e:8c:20:2a:6f:11", "24:6a:0e:dd:dd:d1", ext.mac_cache, cfg.monitored_nets, cfg.gateway_ips, cfg.gateway_macs)
            self.assertNotIn("23.35.2.54", ext.mac_cache)
            self.assertEqual(ext.mac_cache.get("10.10.10.140"), "24:6a:0e:dd:dd:d1")

            f1, m1 = ext.extractor.observe_packet(p1)
            self.assertEqual(m1["responder_ip"], "10.10.10.140")
            self.assertEqual(m1["responder_port"], 58367)

            update_mac_cache(p2, "24:6a:0e:dd:dd:d1", "6e:8c:20:2a:6f:11", ext.mac_cache, cfg.monitored_nets, cfg.gateway_ips, cfg.gateway_macs)
            f2, m2 = ext.extractor.observe_packet(p2)
            self.assertEqual(len(f2), len(FEATURES_SCHEMA))
            self.assertEqual(len(FEATURES_SCHEMA), 40)
            self.assertEqual(m2["initiator_ip"], "23.35.2.54")
            self.assertEqual(m2["responder_ip"], "10.10.10.140")

            flow_id = m2["flow_id"]
            ext.flows[flow_id] = {
                "start_ts": 1000.0,
                "last_ts": 1000.5,
                "pkt_count": 2,
                "features": f2,
                "meta": m2,
                "endpoint_ip": "10.10.10.140",
                "endpoint_mac": "24:6a:0e:dd:dd:d1",
            }
            # Rolling payload & final payload must resolve identical endpoint identity
            rolling_payload = ext._build_inference_payload(flow_id, f2, m2, ext.flows[flow_id], "rolling")
            self.assertIsNotNone(rolling_payload)
            self.assertFalse(rolling_payload["is_final"])
            self.assertEqual(rolling_payload["target_ip"], "10.10.10.140")
            self.assertEqual(rolling_payload["initiator_mac"], "24:6a:0e:dd:dd:d1")

            ext._evaluate_flow(flow_id, "idle")
            final_payload = q_inf.get_nowait()
            self.assertTrue(final_payload["is_final"])
            self.assertEqual(final_payload["target_ip"], "10.10.10.140")
            self.assertEqual(final_payload["initiator_mac"], "24:6a:0e:dd:dd:d1")

    def test_t2_t3_gateway_originated_vs_forwarded_and_guard_drop(self):
        cfg = _make_config()
        mac_cache = {}
        # Gateway-originated packet teaches 10.10.10.1 -> gateway MAC
        p_gw = _pkt(100.0, "10.10.10.1", "10.10.10.140", sport=67, dport=68, proto=17)
        update_mac_cache(p_gw, "6e:8c:20:2a:6f:11", "24:6a:0e:dd:dd:d1", mac_cache, cfg.monitored_nets, cfg.gateway_ips, cfg.gateway_macs)
        self.assertEqual(mac_cache.get("10.10.10.1"), "6e:8c:20:2a:6f:11")
        self.assertEqual(mac_cache.get("10.10.10.140"), "24:6a:0e:dd:dd:d1")

        # Gateway <-> external transit returns unattributed (None, None)
        t_ip, t_mac, reason = resolve_flow_attribution(
            {"initiator_ip": "10.10.10.1", "responder_ip": "8.8.8.8", "src_ip": "10.10.10.1", "dst_ip": "8.8.8.8"},
            None, mac_cache, cfg.monitored_nets, cfg.gateway_ips, cfg.gateway_macs,
        )
        self.assertIsNone(t_ip)
        self.assertIsNone(t_mac)
        self.assertEqual(reason, "unmanaged_or_gateway_transit")

        # Even if mac_cache were poisoned artificially, guard rejects gateway MAC for non-gateway endpoint
        poisoned_cache = {"10.10.10.140": "6e:8c:20:2a:6f:11"}
        g_ip, g_mac, g_reason = resolve_flow_attribution(
            {"initiator_ip": "10.10.10.140", "responder_ip": "23.35.2.54", "src_ip": "10.10.10.140", "dst_ip": "23.35.2.54"},
            None, poisoned_cache, cfg.monitored_nets, cfg.gateway_ips, cfg.gateway_macs,
        )
        self.assertEqual(g_ip, "10.10.10.140")
        self.assertIsNone(g_mac)
        self.assertEqual(g_reason, "gateway_mac_guard_drop")

    @patch("brain.telemetry_agent.requests.post")
    def test_publisher_no_retry_on_400_and_cooldown_prevents_storm(self, mock_post):
        resp_400 = MagicMock()
        resp_400.status_code = 400
        resp_400.text = '{"error":"Host resolution failed for MAC: 62:b0:8d:3b:57:b3"}'
        mock_post.return_value = resp_400

        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(shadow=False, tmpdir=tmp)
            metrics = TelemetryMetrics()
            q_pub = queue.Queue()
            pub = PublisherThread(cfg, metrics, q_pub)
            pub.running = False

            for i in range(3):
                q_pub.put({
                    "flow_id": f"10.10.10.177:{50000+i}-8.8.8.8:53-17",
                    "if_score": -0.05,
                    "decision": "ATTACK",
                    "prob": 0.99,
                    "target_ip": "10.10.10.177",
                    "initiator_mac": "62:b0:8d:3b:57:b3",
                    "is_final": True,
                    "meta": {"src_ip": "8.8.8.8", "dst_ip": "10.10.10.177", "src_port": 53, "dst_port": 50000 + i,
                             "initiator_ip": "10.10.10.177", "initiator_port": 50000 + i, "protocol": 17},
                })

            pub.run()

            # First 400 breaks immediately without 3 retries; next 2 are skipped via MAC cooldown
            self.assertEqual(mock_post.call_count, 1)
            self.assertEqual(metrics.publish_failures, 3)
            posted_json = mock_post.call_args[1]["json"]
            # host field MUST match attributed internal endpoint target_ip, not last packet's src_ip 8.8.8.8
            self.assertEqual(posted_json["host"], "10.10.10.177")
            self.assertEqual(posted_json["mac"], "62:b0:8d:3b:57:b3")

    @patch("brain.telemetry_agent.requests.post")
    def test_shadow_mode_never_posts_to_onos_or_backend(self, mock_post):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(shadow=True, tmpdir=tmp)
            metrics = TelemetryMetrics()
            q_pub = queue.Queue()
            pub = PublisherThread(cfg, metrics, q_pub)
            pub.running = False
            q_pub.put({
                "flow_id": "10.10.10.140:58367-23.35.2.54:443-6",
                "if_score": 0.12,
                "decision": "BENIGN",
                "prob": 0.04,
                "target_ip": "10.10.10.140",
                "initiator_mac": "24:6a:0e:dd:dd:d1",
                "is_final": True,
                "meta": {"src_ip": "10.10.10.140", "dst_ip": "23.35.2.54", "src_port": 58367, "dst_port": 443,
                         "initiator_ip": "23.35.2.54", "initiator_port": 443, "protocol": 6},
            })
            pub.run()

            self.assertEqual(mock_post.call_count, 0)
            self.assertEqual(metrics.predictions_published, 1)
            self.assertTrue(os.path.exists(cfg.shadow_log_path))

    @patch("brain.telemetry_agent.requests.post")
    def test_fi18_http_409_applied_in_progress_sequence_rotation_and_warm_session(self, mock_post):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(shadow=False, tmpdir=tmp)
            # 1. Cold start initializes plain integer sequence_file + sibling .session metadata
            pub1 = PublisherThread(cfg, TelemetryMetrics(), queue.Queue())
            self.assertEqual(pub1.sequence_number, 1)
            self.assertTrue(pub1.collector_id.startswith("python-telemetry-agent-"))
            original_cid = pub1.collector_id

            # 2. HTTP 409 CONFLICT (APPLIED) is acknowledged cleanly without retries or failed log write;
            #    HTTP 409 CONFLICT (IN_PROGRESS) retries with IDENTICAL predictionId & sequence;
            #    HTTP 409 SEQUENCE_COLLISION rotates collector_id session & retries.
            resp_in_prog = MagicMock()
            resp_in_prog.status_code = 409
            resp_in_prog.json.return_value = {"status": "conflict", "conflictType": "IN_PROGRESS"}

            resp_applied = MagicMock()
            resp_applied.status_code = 409
            resp_applied.json.return_value = {"status": "conflict", "conflictType": "APPLIED"}

            resp_seq_coll = MagicMock()
            resp_seq_coll.status_code = 409
            resp_seq_coll.json.return_value = {"status": "conflict", "conflictType": "SEQUENCE_COLLISION"}

            resp_200 = MagicMock()
            resp_200.status_code = 200

            mock_post.side_effect = [resp_in_prog, resp_applied, resp_seq_coll, resp_200]

            pub1.running = False
            pub1.publisher_queue.put({
                "flow_id": "10.10.10.140:50001-8.8.8.8:443-6",
                "if_score": -0.2,
                "decision": "ATTACK",
                "prob": 0.99,
                "target_ip": "10.10.10.140",
                "initiator_mac": "24:6a:0e:dd:dd:d1",
                "is_final": True,
                "meta": {"src_ip": "10.10.10.140", "dst_ip": "8.8.8.8", "src_port": 50001, "dst_port": 443,
                         "initiator_ip": "10.10.10.140", "initiator_port": 50001, "protocol": 6},
            })
            pub1.publisher_queue.put({
                "flow_id": "10.10.10.140:50002-8.8.8.8:443-6",
                "if_score": -0.3,
                "decision": "ATTACK",
                "prob": 0.99,
                "target_ip": "10.10.10.140",
                "initiator_mac": "24:6a:0e:dd:dd:d1",
                "is_final": True,
                "meta": {"src_ip": "10.10.10.140", "dst_ip": "8.8.8.8", "src_port": 50002, "dst_port": 443,
                         "initiator_ip": "10.10.10.140", "initiator_port": 50002, "protocol": 6},
            })
            pub1.run()

            self.assertEqual(mock_post.call_count, 4)
            # IN_PROGRESS -> APPLIED kept same predictionId/collectorId/sequence
            call0 = mock_post.call_args_list[0][1]["json"]
            call1 = mock_post.call_args_list[1][1]["json"]
            self.assertEqual(call0["predictionId"], call1["predictionId"])
            self.assertEqual(call0["collectorId"], original_cid)
            self.assertEqual(call1["sequenceNumber"], 1)

            # SEQUENCE_COLLISION rotated collector_id cleanly while preserving predictionId
            call2 = mock_post.call_args_list[2][1]["json"]
            call3 = mock_post.call_args_list[3][1]["json"]
            self.assertEqual(call2["predictionId"], call3["predictionId"])
            self.assertNotEqual(call2["collectorId"], call3["collectorId"])
            self.assertEqual(call3["sequenceNumber"], 1)
            rotated_cid = pub1.collector_id

            # Plain integer format of sequence_file preserved!
            with open(cfg.sequence_file, "r") as sf:
                self.assertTrue(sf.read().strip().isdigit())

            # Warm restart reloads preserved collector_id & monotonic sequence from .session + sequence_file
            pub2 = PublisherThread(cfg, TelemetryMetrics(), queue.Queue())
            self.assertEqual(pub2.collector_id, rotated_cid)
            self.assertEqual(pub2.sequence_number, pub1.sequence_number)


if __name__ == "__main__":
    unittest.main()


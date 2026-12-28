#!/usr/bin/env python3
"""
Regression suite for the non-destructive 10.10.10.0/24 device visibility filter.

Verifies:
  1. Valid usable IPv4 addresses in 10.10.10.0/24 (including gateway .1 and .254).
  2. Exclusion of 0.0.0.0, Unknown, null/None, empty, malformed, CIDR, port, IPv6, and out-of-subnet IPs.
  3. Subnet boundaries (.0, .255, 10.10.9.254, 10.10.11.1, etc.).
  4. Preservation of duplicate IP (10.10.10.140) entries with distinct MAC addresses.
  5. Single backend visibility rule across /hosts, /metrics, /network/topology, /trust/* without mutating ONOS/SQLite/trust/policy/enforcement state.
  6. Frontend deviceUtils.js parity across valid/invalid/boundary/duplicate cases.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from brain import api_server


class TestDeviceVisibilityFilter(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(api_server.app)
        self.orig_store = api_server.model_manager.soc_store
        self.orig_recent_flows = list(getattr(api_server.model_manager, "recent_flows", []))

    def tearDown(self):
        api_server.model_manager.soc_store = self.orig_store
        api_server.model_manager.recent_flows = self.orig_recent_flows

    def test_valid_ips_and_gateway_inclusion(self):
        valid_cases = [
            "10.10.10.1",     # gateway
            "10.10.10.2",
            "10.10.10.101",
            "10.10.10.140",
            "10.10.10.197",
            "10.10.10.254",   # top usable host
            " 10.10.10.55 ",  # trimmed whitespace
        ]
        for ip in valid_cases:
            with self.subTest(ip=ip):
                self.assertTrue(api_server.is_visible_device_ip(ip), f"Expected visible: {ip!r}")

    def test_invalid_ips_and_subnet_boundaries_excluded(self):
        excluded_cases = [
            "0.0.0.0",
            "Unknown",
            "unknown",
            "No IP",
            "null",
            "NULL",
            "None",
            "N/A",
            "nan",
            "undefined",
            None,
            "",
            "   ",
            False,
            True,
            168430081,
            "10.10.10",
            "10.10.10.256",
            "10.10.10.-1",
            "10.10.10.01",
            "10.10.10.1/24",
            "10.10.10.1:8080",
            "::1",
            "fe80::1",
            "::ffff:10.10.10.1",
            # Subnet boundaries
            "10.10.10.0",     # network address
            "10.10.10.255",   # broadcast address
            "10.10.9.254",
            "10.10.9.255",
            "10.10.11.0",
            "10.10.11.1",
            "10.10.100.1",
            "10.20.20.1",
            "192.168.1.10",
            "192.168.29.1",
            "172.17.0.2",
            "127.0.0.1",
        ]
        for ip in excluded_cases:
            with self.subTest(ip=ip):
                self.assertFalse(api_server.is_visible_device_ip(ip), f"Expected excluded: {ip!r}")

    def test_record_extraction_and_duplicate_ip_preservation(self):
        records = [
            {"mac": "6E:8C:20:2A:6F:11", "ip": "10.10.10.1"},
            {"mac": "00:A0:00:50:53:4E", "ip": "10.10.10.140"},
            {"mac": "24:6A:0E:DD:DD:D1", "ip": "10.10.10.140"},
            {"mac": "aa:bb:cc:11:22:01", "primary_ip": None, "associated_ips": ["10.10.10.254"]},
            {"mac": "aa:bb:cc:11:22:02", "ipAddresses": ["10.10.10.77"]},
            {"mac": "invalid_mac", "ip": "0.0.0.0"},
            {"mac": "C4:7F:51:F0:B6:D2", "ip": "Unknown"},
            {"mac": "aa:bb:cc:11:22:03", "primary_ip": None},
            {"mac": "aa:bb:cc:11:22:04", "primary_ip": ""},
            {"mac": "aa:bb:cc:11:22:05", "ip": "10.10.11.1"},
        ]
        filtered = api_server.filter_visible_devices(records)
        self.assertEqual(len(filtered), 5)
        self.assertEqual(
            [r["mac"] for r in filtered],
            [
                "6E:8C:20:2A:6F:11",
                "00:A0:00:50:53:4E",
                "24:6A:0E:DD:DD:D1",
                "aa:bb:cc:11:22:01",
                "aa:bb:cc:11:22:02",
            ],
        )
        # Ensure original list was not mutated
        self.assertEqual(len(records), 10)

    def test_backend_endpoints_share_consistent_filtered_dataset_non_destructively(self):
        now_ms = int(time.time() * 1000)
        now_ts = time.time()
        now_iso = api_server.utc_now_str()

        # Mirror realistic 25 ONOS records (19 valid + 6 excluded) + boundary out-of-subnet cases
        visible_specs = [
            ("6E:8C:20:2A:6F:11", "10.10.10.1", 95.0, "TRUSTED"),        # gateway
            ("AA:BB:CC:11:22:10", "10.10.10.101", 88.0, "TRUSTED"),
            ("AA:BB:CC:11:22:11", "10.10.10.103", 72.0, "RATE_LIMITED"),
            ("AA:BB:CC:11:22:12", "10.10.10.106", 85.0, "TRUSTED"),
            ("AA:BB:CC:11:22:13", "10.10.10.110", 90.0, "TRUSTED"),
            ("AA:BB:CC:11:22:14", "10.10.10.127", 91.0, "TRUSTED"),
            ("AA:BB:CC:11:22:15", "10.10.10.128", 89.0, "TRUSTED"),
            ("AA:BB:CC:11:22:16", "10.10.10.131", 84.0, "TRUSTED"),
            ("00:A0:00:50:53:4E", "10.10.10.140", 92.0, "TRUSTED"),      # dup IP #1
            ("24:6A:0E:DD:DD:D1", "10.10.10.140", 65.0, "RATE_LIMITED"), # dup IP #2
            ("08:00:27:41:F9:09", "10.10.10.141", 80.0, "TRUSTED"),
            ("AA:BB:CC:11:22:17", "10.10.10.142", 82.0, "TRUSTED"),
            ("AA:BB:CC:11:22:18", "10.10.10.158", 83.0, "TRUSTED"),
            ("AA:BB:CC:11:22:19", "10.10.10.177", 86.0, "TRUSTED"),
            ("AA:BB:CC:11:22:1A", "10.10.10.178", 87.0, "TRUSTED"),
            ("AA:BB:CC:11:22:1B", "10.10.10.181", 81.0, "TRUSTED"),
            ("AA:BB:CC:11:22:1C", "10.10.10.194", 79.0, "RATE_LIMITED"),
            ("AA:BB:CC:11:22:1D", "10.10.10.197", 34.0, "ISOLATED"),     # high-risk valid
            ("AA:BB:CC:11:22:1E", "10.10.10.254", 93.0, "TRUSTED"),      # upper boundary
        ]
        excluded_specs = [
            ("aa:bb:cc:11:22:05", "0.0.0.0", 20.0, "ISOLATED"),
            ("aa:bb:cc:dd:ee:11", "0.0.0.0", 15.0, "BLOCKED"),
            ("invalid_mac", "0.0.0.0", 10.0, "BLOCKED"),
            ("C4:7F:51:F0:B6:D2", "Unknown", 55.0, "MONITORED"),
            ("DC:97:BA:DE:1E:35", "Unknown", 60.0, "MONITORED"),
            ("06:27:F1:8B:31:46", None, 40.0, "RATE_LIMITED"),
            ("AA:BB:CC:99:00:01", "10.10.10.0", 70.0, "TRUSTED"),
            ("AA:BB:CC:99:00:02", "10.10.10.255", 70.0, "TRUSTED"),
            ("AA:BB:CC:99:00:03", "10.10.11.1", 25.0, "BLOCKED"),
            ("AA:BB:CC:99:00:04", "192.168.1.50", 25.0, "BLOCKED"),
            ("AA:BB:CC:99:00:05", "", 25.0, "BLOCKED"),
        ]

        onos_hosts = [
            {
                "mac": mac,
                "ip": ip,
                "trustScore": score,
                "currentState": state,
                "lastSeen": now_ms,
                "assignedPolicyId": f"POLICY_{state}",
            }
            for mac, ip, score, state in (visible_specs + excluded_specs)
        ]

        # Build an in-memory mock store preserving all canonical hosts untouched
        mock_devices = {}
        for mac, ip, score, state in (visible_specs + excluded_specs):
            key = mac.lower()
            mock_devices[key] = {
                "device_id": key,
                "mac": key,
                "primary_ip": ip,
                "associated_ips": [ip] if isinstance(ip, str) and ip else [],
                "trust_score": score,
                "status": state,
                "entity_type": "endpoint",
                "identity_type": api_server.get_identity_type(key, ip or "", "Generic"),
                "enforcement_state": "normal",
                "validated_flows": 5,
                "last_seen": now_ts,
                "last_activity": now_iso,
            }

        fake_store = MagicMock()
        fake_store.devices = dict(mock_devices)
        fake_store.get_canonical_hosts.return_value = list(mock_devices.values())
        fake_store.resolve_canonical_identity.side_effect = lambda m, ip: m or ip
        api_server.model_manager.soc_store = fake_store
        api_server.model_manager.recent_flows = [
            {"src_ip": "10.10.10.197", "dst_ip": "10.10.10.1"},
            {"src_ip": "10.10.10.197", "dst_ip": "8.8.8.8"},
            {"src_ip": "0.0.0.0", "dst_ip": "10.10.10.140"},
        ]

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {"hosts": onos_hosts}

        expected_visible_trusts = [s for _, _, s, _ in visible_specs]
        expected_avg_trust = round(sum(expected_visible_trusts) / len(expected_visible_trusts), 1)

        with patch("requests.get", return_value=fake_resp):
            r_hosts = self.client.get("/hosts")
            self.assertEqual(r_hosts.status_code, 200)
            hosts_json = r_hosts.json()
            self.assertEqual(len(hosts_json), 19)
            hosts_ips = [h["primary_ip"] for h in hosts_json]
            self.assertIn("10.10.10.1", hosts_ips)
            self.assertIn("10.10.10.254", hosts_ips)
            self.assertEqual(hosts_ips.count("10.10.10.140"), 2)
            # Duplicate IP MACs remain separate and unmerged
            macs_for_140 = {h["device_id"] for h in hosts_json if h["primary_ip"] == "10.10.10.140"}
            self.assertEqual(macs_for_140, {"00:a0:00:50:53:4e", "24:6a:0e:dd:dd:d1"})

            r_trust_devs = self.client.get("/trust/devices")
            self.assertEqual(r_trust_devs.status_code, 200)
            self.assertEqual(r_trust_devs.json()["count"], 19)
            self.assertEqual(len(r_trust_devs.json()["devices"]), 19)

            r_trust_stats = self.client.get("/trust/statistics")
            self.assertEqual(r_trust_stats.status_code, 200)
            stats_body = r_trust_stats.json()["statistics"]
            self.assertEqual(stats_body["total_devices"], 19)
            self.assertEqual(stats_body["scored_devices"], 19)
            self.assertEqual(stats_body["average_trust"], expected_avg_trust)

            r_high_risk = self.client.get("/trust/high-risk?threshold=50")
            self.assertEqual(r_high_risk.status_code, 200)
            # Out-of-subnet / 0.0.0.0 low-trust records must NOT leak into high-risk count
            self.assertEqual(r_high_risk.json()["count"], 1)
            self.assertEqual(r_high_risk.json()["devices"][0]["ip"], "10.10.10.197")

            r_hidden_lookup = self.client.get("/trust/devices/invalid_mac")
            self.assertEqual(r_hidden_lookup.status_code, 404)

        r_metrics = self.client.get("/metrics")
        self.assertEqual(r_metrics.status_code, 200)
        metrics_body = r_metrics.json()
        self.assertEqual(metrics_body["host_count"], 19)
        self.assertEqual(metrics_body["monitored_count"], 19)
        self.assertEqual(metrics_body["average_trust"], expected_avg_trust)

        r_topo = self.client.get("/network/topology")
        self.assertEqual(r_topo.status_code, 200)
        topo_body = r_topo.json()
        self.assertEqual(topo_body["count"], 19)
        self.assertEqual(len(topo_body["nodes"]), 19)
        topo_ips = [n["ip"] for n in topo_body["nodes"]]
        self.assertIn("10.10.10.1", topo_ips)
        self.assertIn("10.10.10.254", topo_ips)
        self.assertEqual(topo_ips.count("10.10.10.140"), 2)
        self.assertNotIn("8.8.8.8", topo_ips)
        self.assertNotIn("0.0.0.0", topo_ips)
        self.assertEqual(topo_body["edge_count"], 1)  # Only 10.10.10.197 <-> 10.10.10.1 passes

        # Non-destructive check: original store entries and attributes were never deleted or mutated
        self.assertEqual(len(mock_devices), len(visible_specs) + len(excluded_specs))
        self.assertEqual(mock_devices["invalid_mac"]["trust_score"], 10.0)
        self.assertEqual(mock_devices["00:a0:00:50:53:4e"]["trust_score"], 92.0)
        self.assertEqual(mock_devices["24:6a:0e:dd:dd:d1"]["trust_score"], 65.0)

    def test_frontend_device_utils_filter_parity(self):
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime unavailable for ES module parity check")

        device_utils_uri = (PROJECT_ROOT / "dashboard" / "src" / "utils" / "deviceUtils.js").as_uri()
        script = f"""
import assert from 'node:assert/strict';
import {{ extractDeviceIp, isVisibleDeviceIp, isVisibleDevice, filterVisibleDevices }} from {json.dumps(device_utils_uri)};

for (const ip of ['10.10.10.1', '10.10.10.2', '10.10.10.140', '10.10.10.254', ' 10.10.10.99 ']) {{
  assert.equal(isVisibleDeviceIp(ip), true, `expected visible: ${{ip}}`);
}}
for (const ip of [
  '0.0.0.0', 'Unknown', 'unknown', 'No IP', 'null', 'None', null, undefined, '', '   ',
  '10.10.10', '10.10.10.256', '10.10.10.01', '10.10.10.1/24', '10.10.10.1:80', '::1',
  '10.10.10.0', '10.10.10.255', '10.10.9.254', '10.10.11.1', '192.168.1.10', '172.17.0.2'
]) {{
  assert.equal(isVisibleDeviceIp(ip), false, `expected excluded: ${{String(ip)}}`);
}}

const sample = [
  {{ device_id: '6e:8c:20:2a:6f:11', primary_ip: '10.10.10.1' }},
  {{ device_id: '00:a0:00:50:53:4e', primary_ip: '10.10.10.140' }},
  {{ device_id: '24:6a:0e:dd:dd:d1', primary_ip: '10.10.10.140' }},
  {{ device_id: 'aa:bb:cc:11:22:99', ips: ['10.10.10.254'] }},
  {{ device_id: 'invalid_mac', ip: '0.0.0.0' }},
  {{ device_id: 'c4:7f:51:f0:b6:d2', ip: 'Unknown' }},
  {{ device_id: 'dc:97:ba:de:1e:35', primary_ip: null }},
  {{ device_id: '06:27:f1:8b:31:46', primary_ip: '10.10.11.1' }},
];
const out = filterVisibleDevices(sample);
assert.equal(out.length, 4);
assert.deepEqual(
  out.map(d => d.device_id),
  ['6e:8c:20:2a:6f:11', '00:a0:00:50:53:4e', '24:6a:0e:dd:dd:d1', 'aa:bb:cc:11:22:99']
);
console.log('JS_FILTER_PARITY_OK');
"""
        env = dict(os.environ)
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, f"Node parity failed: {proc.stderr or proc.stdout}")
        self.assertIn("JS_FILTER_PARITY_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()


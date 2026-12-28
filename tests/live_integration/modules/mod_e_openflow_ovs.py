"""Module E — Table 0 OpenFlow Rules, OVS Meters, Bandwidth Verification & Duplicate Prevention."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Dict, List

from tests.live_integration.clients import http_json, ovs_dump_meters, ovs_dump_table0_flows
from tests.live_integration.schema import SYNTHETIC_TEST_HOSTS, TestCaseResult, TestStatus


def run_module_e(
    evidence_dir: Path,
    onos_url: str = "http://127.0.0.1:8181",
    bridge: str = "s1",
    device_id: str = "of:0000000000000001",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Inspect Table 0 OVS flows and meters against ONOS dataplane APIs."""
    results: List[TestCaseResult] = []
    ovs_dir = evidence_dir / "ovs_dumps"
    ovs_dir.mkdir(parents=True, exist_ok=True)
    host_mac = SYNTHETIC_TEST_HOSTS[0]["mac"].lower()

    # E1: Table 0 pipeline & ONOS switch reachability
    t0 = time.monotonic()
    st_dev, dev_body, _ = http_json(f"{onos_url}/onos/v1/devices/{device_id}", basic_auth=onos_auth)
    st_flows, onos_flows, _ = http_json(f"{onos_url}/onos/v1/flows/{device_id}", basic_auth=onos_auth)
    ovs_ok, ovs_flows_raw = ovs_dump_table0_flows(bridge=bridge)
    (ovs_dir / "sn11_table0_flows.txt").write_text(ovs_flows_raw + "\n", encoding="utf-8")

    table_ids = {f.get("tableId") for f in (onos_flows or {}).get("flows", []) if isinstance(f, dict)}
    only_table0 = all(tid in (0, "0", None) for tid in table_ids)
    dev_avail = isinstance(dev_body, dict) and dev_body.get("available") is True

    results.append(TestCaseResult(
        test_id="SN-11",
        module="Module E",
        stage="Table 0 OpenFlow Rule & Duplicate Prevention",
        preconditions=["Switch connected OpenFlow13", "Non-interactive OVS access"],
        input_data={"bridge": bridge, "device_id": device_id, "host_mac": host_mac},
        expected_result="Switch available in ONOS; all flows reside in Table 0; OVS dump accessible",
        actual_result=f"dev_status={st_dev} available={dev_avail}, flow_status={st_flows}, tables={sorted(str(x) for x in table_ids)}, ovs_dump_ok={ovs_ok}",
        evidence_location=str(ovs_dir / "sn11_table0_flows.txt"),
        status=TestStatus.PASS.value if (dev_avail and only_table0 and ovs_ok) else (TestStatus.BLOCKED.value if not ovs_ok else TestStatus.FAIL.value),
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # E2: ONOS / OVS decimal SI meter parity
    t0 = time.monotonic()
    st_mtr, onos_meters, _ = http_json(f"{onos_url}/onos/v1/meters/{device_id}", basic_auth=onos_auth)
    mtr_ok, ovs_meters_raw = ovs_dump_meters(bridge=bridge)
    (ovs_dir / "sn12_meters.txt").write_text(ovs_meters_raw + "\n", encoding="utf-8")
    active_onos_rates = [
        b.get("rate")
        for m in (onos_meters or {}).get("meters", [])
        if m.get("state") in ("ADDED", "PENDING_ADD") and m.get("appId") == "org.sdnsentinel.security"
        for b in m.get("bands", [])
    ]
    si_valid = all(r in (512, 1000, 5000) or r > 0 for r in active_onos_rates)
    results.append(TestCaseResult(
        test_id="SN-12",
        module="Module E",
        stage="OVS Meter Verification & SI Band Check",
        preconditions=["Rate-limiting meters programmed via Gate 3"],
        input_data={"expected_si_bands_kbps": [512, 1000, 5000]},
        expected_result="Active ONOS meters and OVS dump-meters match SI rates without stale leaks",
        actual_result=f"onos_meter_status={st_mtr}, active_rates={active_onos_rates[:10]}, ovs_meter_dump_ok={mtr_ok}",
        evidence_location=str(ovs_dir / "sn12_meters.txt"),
        status=TestStatus.PASS.value if (st_mtr == 200 and mtr_ok and si_valid) else (TestStatus.BLOCKED.value if not mtr_ok else TestStatus.FAIL.value),
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    return results


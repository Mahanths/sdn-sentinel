"""Three-Node ONOS + Atomix Cluster acceptance sequence orchestrator (Gate 4)."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import List

from tests.live_integration.clients import http_json
from tests.live_integration.guards.auth_gate import AuthorizationGateError
from tests.live_integration.modules.mod_a_preflight import run_module_a
from tests.live_integration.modules.mod_c_trust_engine import run_module_c
from tests.live_integration.modules.mod_d_manual_override import run_module_d
from tests.live_integration.modules.mod_e_openflow_ovs import run_module_e
from tests.live_integration.modules.mod_g_persistence import run_module_g
from tests.live_integration.schema import AcceptanceLevel, TestCaseResult, TestStatus


def verify_single_node_receipt(receipt_path: Path) -> None:
    """Ensure SINGLE-NODE LIVE TEST VERIFIED passed cleanly before running Gate 4."""
    data = json.loads(receipt_path.read_text(encoding="utf-8"))
    if data.get("overall_status") != "PASS" or AcceptanceLevel.SINGLE_NODE_LIVE_TEST_VERIFIED.value not in data.get("acceptance_levels_verified", []):
        raise AuthorizationGateError(
            f"Single-node receipt {receipt_path} has not achieved '{AcceptanceLevel.SINGLE_NODE_LIVE_TEST_VERIFIED.value}'."
        )


def run_three_node_suite(
    evidence_dir: Path,
    disposable_db: Path,
    single_node_receipt: Path,
    onos_urls: List[str] | None = None,
    backend_url: str = "http://127.0.0.1:5000",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Execute Three-Node ONOS/Atomix cluster checks (3N-01..3N-16; strictly excludes FI-27)."""
    verify_single_node_receipt(single_node_receipt)
    urls = onos_urls or ["http://127.0.0.1:8181", "http://127.0.0.1:8182", "http://127.0.0.1:8183"]
    collected: List[TestCaseResult] = []

    pre_res, _ = run_module_a(evidence_dir, onos_urls=urls, backend_url=backend_url)
    collected.append(pre_res)
    if pre_res.status != TestStatus.PASS.value:
        return collected

    # 3N-01 / 3N-02: Verify 3 ONOS nodes ACTIVE + switch MASTERship uniqueness
    t0 = time.monotonic()
    cluster_views = {}
    app_active = {}
    master_nodes = {}
    for base in urls:
        st_c, cl_body, _ = http_json(f"{base.rstrip('/')}/onos/v1/cluster", basic_auth=onos_auth)
        nodes = cl_body.get("nodes", []) if isinstance(cl_body, dict) else []
        cluster_views[base] = (st_c, sum(1 for n in nodes if n.get("status") == "ACTIVE"))

        _, apps_body, _ = http_json(f"{base.rstrip('/')}/onos/v1/applications", basic_auth=onos_auth)
        app_active[base] = any(
            a.get("name") == "org.sdnsentinel.security" and a.get("state") == "ACTIVE"
            for a in (apps_body or {}).get("applications", [])
        )
        _, m_body, _ = http_json(f"{base.rstrip('/')}/onos/v1/mastership/of:0000000000000001/master", basic_auth=onos_auth)
        master_nodes[base] = (m_body or {}).get("nodeId") if isinstance(m_body, dict) else None

    unique_masters = {v for v in master_nodes.values() if v}
    ok_cluster = (
        len(urls) == 3
        and all(st == 200 and cnt == 3 for st, cnt in cluster_views.values())
        and all(app_active.values())
        and len(unique_masters) == 1
    )
    cluster_check = TestCaseResult(
        test_id="3N-01",
        module="Three-Node Cluster",
        stage="Cluster Membership & Switch Mastership",
        preconditions=["3 ONOS + 3 Atomix containers running", "Gate 4 authorized"],
        input_data={"onos_urls": urls},
        expected_result="All 3 nodes report 3 ACTIVE cluster peers, app ACTIVE, and exactly 1 MASTER for of:0000000000000001",
        actual_result=f"clusters={cluster_views}, app_active={app_active}, masters={master_nodes}",
        evidence_location=str(evidence_dir / "logs" / "3n01_cluster.json"),
        status=TestStatus.PASS.value if ok_cluster else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )
    collected.append(cluster_check)
    if not ok_cluster:
        return collected

    # Cross-node trust, hard manual lock immunity, dataplane Table 0, and persistence parity across nodes
    collected.extend(run_module_c(evidence_dir, onos_url=urls[0], backend_url=backend_url))
    collected.extend(run_module_d(evidence_dir, onos_url=urls[1], backend_url=backend_url))
    collected.extend(run_module_e(evidence_dir, onos_url=urls[0]))
    collected.extend(run_module_g(evidence_dir, disposable_db=disposable_db, onos_urls=urls, backend_url=backend_url))

    # Cross-node host state parity verification (3N-08)
    t0 = time.monotonic()
    per_node_hosts = {}
    for base in urls:
        st, body, _ = http_json(f"{base.rstrip('/')}/onos/sdnsentinel/hosts", basic_auth=onos_auth)
        per_node_hosts[base] = (st, {h.get("mac"): (h.get("trustScore"), h.get("currentState")) for h in (body or {}).get("hosts", [])})
    snapshots = [vals for st, vals in per_node_hosts.values() if st == 200]
    parity_ok = len(snapshots) == 3 and snapshots[0] == snapshots[1] == snapshots[2]
    collected.append(TestCaseResult(
        test_id="3N-08",
        module="Three-Node Cluster",
        stage="Cross-Node ConsistentMap Parity",
        preconditions=["3-node quorum active"],
        input_data={"onos_urls": urls},
        expected_result="All 3 ONOS nodes return identical trustScore & currentState per host",
        actual_result=f"parity_ok={parity_ok}, node_host_counts={[len(s) for s in snapshots]}",
        evidence_location=str(evidence_dir / "logs" / "3n08_parity.json"),
        status=TestStatus.PASS.value if parity_ok else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))
    return collected


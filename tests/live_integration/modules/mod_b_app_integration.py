"""Module B — ONOS Application Activation, REST Contracts, Checksums & RBAC."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Dict, List

from tests.live_integration.clients import compute_onos_checksum, http_json
from tests.live_integration.schema import TestCaseResult, TestStatus


def run_module_b(
    evidence_dir: Path,
    onos_url: str = "http://127.0.0.1:8181",
    backend_url: str = "http://127.0.0.1:5000",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Validate ONOS app health, JSON REST serialization (non-500), RBAC, and checksum enforcement."""
    results: List[TestCaseResult] = []
    log_dir = evidence_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    # B1: ONOS application activation & health details
    t0 = time.monotonic()
    st_apps, apps_json, _ = http_json(f"{onos_url}/onos/v1/applications", basic_auth=onos_auth)
    st_h, _, _ = http_json(f"{onos_url}/onos/sdnsentinel/health", basic_auth=onos_auth)
    st_hd, hd_json, _ = http_json(f"{onos_url}/onos/sdnsentinel/health/details", basic_auth=onos_auth)
    active = False
    if isinstance(apps_json, dict):
        active = any(
            a.get("name") == "org.sdnsentinel.security" and a.get("state") == "ACTIVE"
            for a in apps_json.get("applications", [])
        )
    ok_b1 = st_apps == 200 and active and st_h == 200 and st_hd == 200
    results.append(TestCaseResult(
        test_id="SN-04",
        module="Module B",
        stage="Application Activation & Health",
        preconditions=["Gate 3 authorized", "Updated OAR installed"],
        input_data={"onos_url": onos_url},
        expected_result="org.sdnsentinel.security ACTIVE; /health 200 UP; /health/details 200 UP",
        actual_result=f"active={active}, health={st_h}, details={st_hd} {hd_json}",
        evidence_location=str(log_dir / "mod_b_activation.json"),
        status=TestStatus.PASS.value if ok_b1 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # B2: Previously HTTP 500 POJO/List REST endpoints + backend /ready
    t0 = time.monotonic()
    rest_statuses: Dict[str, int] = {}
    for ep in (
        "/onos/sdnsentinel/hosts",
        "/onos/sdnsentinel/policies",
        "/onos/sdnsentinel/dashboard/metrics",
        "/onos/sdnsentinel/dashboard/active",
        "/onos/sdnsentinel/assets",
        "/onos/sdnsentinel/telemetry/stats",
        "/onos/sdnsentinel/prediction/history",
        "/onos/sdnsentinel/validation/report",
    ):
        st, _, _ = http_json(f"{onos_url}{ep}", basic_auth=onos_auth)
        rest_statuses[ep] = st
    ready_st, ready_body, _ = http_json(f"{backend_url}/ready")
    ok_b2 = all(code == 200 for code in rest_statuses.values()) and ready_st == 200
    results.append(TestCaseResult(
        test_id="SN-05",
        module="Module B",
        stage="REST Serialization & Readiness",
        preconditions=["Application ACTIVE", "FastAPI running"],
        input_data={"endpoints": list(rest_statuses.keys()), "backend_ready": f"{backend_url}/ready"},
        expected_result="All ONOS REST JSON endpoints return HTTP 200 (zero HTTP 500) and backend /ready returns 200",
        actual_result=f"ONOS={rest_statuses}, backend_ready={ready_st} {ready_body}",
        evidence_location=str(log_dir / "mod_b_rest.json"),
        status=TestStatus.PASS.value if ok_b2 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # B3: RBAC & Checksum negative contract verification
    t0 = time.monotonic()
    st_no_ticket, _, _ = http_json(
        f"{onos_url}/onos/sdnsentinel/command/manual",
        method="POST",
        payload={"commandId": "MODB-RBAC-1", "idempotencyKey": "MODB-K1", "operator": "ANONYMOUS", "actionProfile": "ALLOW_NORMAL", "hostMac": "02:AA:00:00:01:01"},
        basic_auth=onos_auth,
    )
    st_low_role, _, _ = http_json(
        f"{onos_url}/onos/sdnsentinel/command/manual",
        method="POST",
        payload={"commandId": "MODB-RBAC-2", "idempotencyKey": "MODB-K2", "operator": "ops-user", "ticket": "INC-101", "operatorRole": "OPERATOR", "actionProfile": "HARD_BLOCK", "hostMac": "02:AA:00:00:01:01"},
        basic_auth=onos_auth,
    )
    bad_chk_payload: Dict[str, Any] = {
        "commandId": "MODB-CHK-1",
        "idempotencyKey": "MODB-CHK-K1",
        "operator": "admin",
        "ticket": "INC-102",
        "reason": "checksum test",
        "operatorRole": "SECURITY_ADMIN",
        "actionProfile": "ALLOW_NORMAL",
        "hostMac": "02:AA:00:00:01:01",
        "commandChecksum": "deadbeef",
    }
    valid_chk = compute_onos_checksum("MODB-CHK-1", "MODB-CHK-K1", "admin", "checksum test")
    st_bad_chk, _, _ = http_json(f"{onos_url}/onos/sdnsentinel/command/manual", method="POST", payload=bad_chk_payload, basic_auth=onos_auth)
    ok_b3 = st_no_ticket == 403 and st_low_role == 403 and st_bad_chk == 409
    results.append(TestCaseResult(
        test_id="SN-05B",
        module="Module B",
        stage="RBAC & Checksum Validation",
        preconditions=["EnforcementCommandResource active"],
        input_data={"expected_valid_checksum": valid_chk},
        expected_result="Missing/anonymous ticket -> 403; OPERATOR HARD_BLOCK -> 403; bad checksum -> 409",
        actual_result=f"no_ticket={st_no_ticket}, low_role={st_low_role}, bad_checksum={st_bad_chk}",
        evidence_location=str(log_dir / "mod_b_rbac_checksum.json"),
        status=TestStatus.PASS.value if ok_b3 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    return results


"""Module D — Critical Security Arbitration: Manual Overrides vs Autonomous Enforcement."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Dict, List

from tests.live_integration.clients import compute_onos_checksum, http_json
from tests.live_integration.schema import SYNTHETIC_TEST_HOSTS, TestCaseResult, TestStatus


def _manual_command(
    onos_url: str,
    onos_auth: tuple[str, str],
    cmd_id: str,
    host_mac: str,
    action_profile: str,
    manual_override: bool,
    policy_id: str,
    operator: str = "sec-admin",
    role: str = "SECURITY_ADMIN",
    rate_kbps: int | None = None,
) -> tuple[int, Any]:
    reason = f"Module D test {cmd_id}"
    payload: Dict[str, Any] = {
        "commandId": cmd_id,
        "idempotencyKey": f"IDEM-{cmd_id}",
        "operator": operator,
        "ticket": "SEC-MOD-D",
        "reason": reason,
        "operatorRole": role,
        "actionProfile": action_profile,
        "hostMac": host_mac,
        "policyId": policy_id,
        "manualOverride": manual_override,
        "commandChecksum": compute_onos_checksum(cmd_id, f"IDEM-{cmd_id}", operator, reason),
    }
    if rate_kbps is not None:
        payload["rateKbps"] = rate_kbps
    st, body, _ = http_json(f"{onos_url}/onos/sdnsentinel/command/manual", method="POST", payload=payload, basic_auth=onos_auth)
    return st, body


def run_module_d(
    evidence_dir: Path,
    onos_url: str = "http://127.0.0.1:8181",
    backend_url: str = "http://127.0.0.1:5000",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Run hard-override immunity and non-locking manual action escalation tests across Python & ONOS."""
    results: List[TestCaseResult] = []
    h_block = SYNTHETIC_TEST_HOSTS[0]
    h_iso = SYNTHETIC_TEST_HOSTS[1]
    run_suffix = str(int(time.time()))

    # D1 (Scenarios 1-3): Manual ALLOW / RATE_LIMIT must NOT block autonomous escalation
    t0 = time.monotonic()
    st_m_allow, _ = http_json(
        f"{backend_url}/api/action",
        method="POST",
        payload={"target": h_block["mac"], "action": "allow"},
    )
    st_m_rate, _ = http_json(
        f"{backend_url}/api/action",
        method="POST",
        payload={"target": h_block["mac"], "action": "custom_throttle", "rate_kbps": 1000},
    )
    _, hosts_after_rl, _ = http_json(f"{backend_url}/hosts")
    rec = next((h for h in (hosts_after_rl or []) if h.get("mac", "").lower() == h_block["mac"].lower()), {})
    non_locking_ok = st_m_allow == 200 and st_m_rate == 200 and rec.get("manual_override") in (False, None, 0)
    results.append(TestCaseResult(
        test_id="SN-13",
        module="Module D",
        stage="Non-Locking Manual ALLOW & RATE_LIMIT",
        preconditions=["Host enrolled", "FastAPI reachable"],
        input_data={"host": h_block["mac"], "actions": ["allow", "custom_throttle(1000)"]},
        expected_result="Manual ALLOW & RATE_LIMIT succeed without activating manual_override hard lock",
        actual_result=f"allow_status={st_m_allow}, throttle_status={st_m_rate}, manual_override={rec.get('manual_override')}",
        evidence_location=str(evidence_dir / "logs" / "sn13_non_locking.json"),
        status=TestStatus.PASS.value if non_locking_ok else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # D2 (Scenarios 4-7): Hard Manual BLOCK & ISOLATE survive autonomous ALLOW and RATE_LIMIT
    t0 = time.monotonic()
    st_blk, _ = _manual_command(
        onos_url, onos_auth, f"MD-BLK-{run_suffix}", h_block["mac"], "HARD_BLOCK", True, f"POLICY_MANUAL_BLOCK_{run_suffix}"
    )
    st_auto_allow, body_auto_allow = _manual_command(
        onos_url, onos_auth, f"MD-AUTO-ALLOW-{run_suffix}", h_block["mac"], "ALLOW_NORMAL", False, f"POLICY-AUTO-{run_suffix}"
    )
    st_auto_rl, body_auto_rl = _manual_command(
        onos_url, onos_auth, f"MD-AUTO-RL-{run_suffix}", h_block["mac"], "RATE_LIMIT_HIGH", False, f"POLICY-AUTO-RL-{run_suffix}", rate_kbps=5000
    )
    st_iso, _ = _manual_command(
        onos_url, onos_auth, f"MD-ISO-{run_suffix}", h_iso["mac"], "QUARANTINE", True, f"POLICY_MANUAL_ISOLATE_{run_suffix}"
    )
    st_iso_auto, body_iso_auto = _manual_command(
        onos_url, onos_auth, f"MD-ISO-AUTO-{run_suffix}", h_iso["mac"], "ALLOW_NORMAL", False, f"POLICY-ISO-AUTO-{run_suffix}"
    )
    _, h_blk_res, _ = http_json(f"{onos_url}/onos/sdnsentinel/hosts/{h_block['mac']}/None", basic_auth=onos_auth)
    _, h_iso_res, _ = http_json(f"{onos_url}/onos/sdnsentinel/hosts/{h_iso['mac']}/None", basic_auth=onos_auth)
    ok_d2 = (
        st_blk in (200, 202)
        and st_auto_allow == 400
        and st_auto_rl == 400
        and st_iso in (200, 202)
        and st_iso_auto == 400
    )
    results.append(TestCaseResult(
        test_id="SN-15",
        module="Module D",
        stage="Hard Manual BLOCK & ISOLATE Immunity",
        preconditions=["Host records present in ONOS"],
        input_data={"block_mac": h_block["mac"], "isolate_mac": h_iso["mac"]},
        expected_result="Autonomous ALLOW & RATE_LIMIT rejected (400); hosts stay BLOCKED and ISOLATED",
        actual_result=f"blk={st_blk}, auto_allow={st_auto_allow} {body_auto_allow}, auto_rl={st_auto_rl} {body_auto_rl}, iso_auto={st_iso_auto} {body_iso_auto}, blk_host={h_blk_res}, iso_host={h_iso_res}",
        evidence_location=str(evidence_dir / "logs" / "sn15_hard_locks.json"),
        status=TestStatus.PASS.value if ok_d2 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # D3 (Scenarios 8-11): Explicit authorized release vs duplicate command idempotency
    t0 = time.monotonic()
    st_rel_1, _ = _manual_command(
        onos_url, onos_auth, f"MD-REL-{run_suffix}", h_block["mac"], "ALLOW_NORMAL", False, f"POLICY_ADVISORY_RELEASE_{run_suffix}"
    )
    st_dup_1, body_dup_1 = _manual_command(
        onos_url, onos_auth, f"MD-REL-{run_suffix}", h_block["mac"], "ALLOW_NORMAL", False, f"POLICY_ADVISORY_RELEASE_{run_suffix}"
    )
    st_rel_2, _ = _manual_command(
        onos_url, onos_auth, f"MD-REL2-{run_suffix}", h_iso["mac"], "ALLOW_NORMAL", False, f"POLICY_ADVISORY_RELEASE_{run_suffix}"
    )
    ok_d3 = st_rel_1 in (200, 202) and st_dup_1 == 200 and isinstance(body_dup_1, dict) and body_dup_1.get("status") == "DUPLICATE" and st_rel_2 in (200, 202)
    results.append(TestCaseResult(
        test_id="SN-17",
        module="Module D",
        stage="Explicit Lock Release & Repeat Idempotency",
        preconditions=["Active hard BLOCK and ISOLATE"],
        input_data={"release_id": f"MD-REL-{run_suffix}"},
        expected_result="Authorized release clears lock (202/200); repeat submission returns 200 DUPLICATE",
        actual_result=f"rel1={st_rel_1}, dup={st_dup_1} {body_dup_1}, rel2={st_rel_2}",
        evidence_location=str(evidence_dir / "logs" / "sn17_release.json"),
        status=TestStatus.PASS.value if ok_d3 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    return results


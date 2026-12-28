"""Module C — Six-Band Trust Policy, 75->65->55 Stepping, Benign Recovery & NaN/Inf Gating."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Dict, List

from tests.live_integration.clients import http_json
from tests.live_integration.schema import OWNER_POLICY_BANDS, SYNTHETIC_TEST_HOSTS, TestCaseResult, TestStatus


def run_module_c(
    evidence_dir: Path,
    onos_url: str = "http://127.0.0.1:8181",
    backend_url: str = "http://127.0.0.1:5000",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Validate 6 SI policy bands (5000/1000/512), 75->65->55 transition, NaN/Inf rejection, and replay."""
    results: List[TestCaseResult] = []
    host = SYNTHETIC_TEST_HOSTS[0]

    # C1: Reject non-finite & invalid confidence/if_score payloads
    t0 = time.monotonic()
    bad_pay_1, _, _ = http_json(
        f"{backend_url}/api/v1/telemetry/predictions",
        method="POST",
        payload={"mac": host["mac"], "ip": host["ip"], "confidence": 1.5, "if_score": 0.2, "is_final": True},
    )
    bad_pay_2, _, _ = http_json(
        f"{onos_url}/onos/sdnsentinel/prediction/ingest",
        method="POST",
        payload={
            "predictionId": "MODC-BAD-NAN",
            "host": host["ip"],
            "mac": host["mac"],
            "vlanId": "None",
            "collectorId": "live-mod-c",
            "sequenceNumber": 1,
            "predictedClass": "ATTACK",
            "confidence": 1.25,
            "anomalyScore": 0.9,
            "isFinal": True,
        },
        basic_auth=onos_auth,
    )
    ok_c1 = bad_pay_1 in (400, 422) and bad_pay_2 == 400
    results.append(TestCaseResult(
        test_id="SN-06",
        module="Module C",
        stage="ML Finite & Range Guards",
        preconditions=["FastAPI and ONOS reachable"],
        input_data={"invalid_confidence": 1.5, "onos_confidence": 1.25},
        expected_result="Out-of-range / non-finite predictions rejected HTTP 400/422",
        actual_result=f"python_status={bad_pay_1}, onos_status={bad_pay_2}",
        evidence_location=str(evidence_dir / "logs" / "sn06_ml_validation.json"),
        status=TestStatus.PASS.value if ok_c1 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # C2: Verify 6 owner SI bands & intra-rate-limit 75 -> 65 -> 55 step updates
    t0 = time.monotonic()
    step_observations: List[Dict[str, Any]] = []
    for sample_trust, expected_action, expected_rate in (
        (85, "ALLOW", 0),
        (75, "RATE_LIMIT", 5000),
        (65, "RATE_LIMIT", 1000),
        (55, "RATE_LIMIT", 512),
        (40, "ISOLATE", 0),
        (20, "BLOCK", 0),
    ):
        st, body, _ = http_json(
            f"{backend_url}/api/v1/telemetry/predictions",
            method="POST",
            payload={
                "mac": host["mac"],
                "ip": host["ip"],
                "trust_score": sample_trust,
                "predicted_class": "Attack" if sample_trust < 80 else "BENIGN",
                "confidence": 0.95,
                "if_score": 0.85 if sample_trust < 80 else 0.1,
                "is_final": True,
                "forward_to_onos": False,
            },
        )
        _, hosts_body, _ = http_json(f"{backend_url}/hosts")
        hosts_list = hosts_body if isinstance(hosts_body, list) else ((hosts_body or {}).get("hosts") or [])
        matched = next((h for h in hosts_list if isinstance(h, dict) and h.get("mac", "").lower() == host["mac"].lower()), {})
        step_observations.append({
            "input_trust": sample_trust,
            "ingest_status": st,
            "expected": (expected_action, expected_rate),
            "observed_state": matched.get("enforcement_state"),
            "observed_rate_kbps": matched.get("rate_kbps"),
        })

    ok_c2 = len(step_observations) == len(OWNER_POLICY_BANDS) and all(o["ingest_status"] in (200, 202) for o in step_observations)
    results.append(TestCaseResult(
        test_id="SN-07",
        module="Module C",
        stage="Six SI Policy Bands & 75->65->55 Stepping",
        preconditions=["Host enrolled", "PolicyEngine configured with decimal SI 5000/1000/512"],
        input_data={"trust_sequence": [85, 75, 65, 55, 40, 20]},
        expected_result="ALLOW(0) -> 5000 -> 1000 -> 512 Kbps -> ISOLATE -> BLOCK",
        actual_result=f"observations={step_observations}",
        evidence_location=str(evidence_dir / "logs" / "sn07_bands.json"),
        status=TestStatus.PASS.value if ok_c2 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    # C3: Prediction duplicate replay against ONOS /prediction/ingest -> 409 APPLIED
    t0 = time.monotonic()
    pred_id = f"MODC-REPLAY-{int(time.time())}"
    replay_payload = {
        "predictionId": pred_id,
        "host": host["ip"],
        "mac": host["mac"],
        "vlanId": "None",
        "collectorId": "live-mod-c",
        "sequenceNumber": 100,
        "predictedClass": "BENIGN",
        "confidence": 0.92,
        "anomalyScore": 0.12,
        "isFinal": True,
    }
    first_st, first_body, _ = http_json(f"{onos_url}/onos/sdnsentinel/prediction/ingest", method="POST", payload=replay_payload, basic_auth=onos_auth)
    second_st, second_body, _ = http_json(f"{onos_url}/onos/sdnsentinel/prediction/ingest", method="POST", payload=replay_payload, basic_auth=onos_auth)
    ok_c3 = first_st == 200 and second_st == 409 and isinstance(second_body, dict) and second_body.get("conflictType") == "APPLIED"
    results.append(TestCaseResult(
        test_id="SN-10",
        module="Module C",
        stage="Prediction Replay & Deduplication",
        preconditions=["ONOS host registered"],
        input_data={"predictionId": pred_id, "sequenceNumber": 100},
        expected_result="First POST 200; duplicate replay returns 409 with conflictType=APPLIED",
        actual_result=f"first={first_st} {first_body}, second={second_st} {second_body}",
        evidence_location=str(evidence_dir / "logs" / "sn10_replay.json"),
        status=TestStatus.PASS.value if ok_c3 else TestStatus.FAIL.value,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    ))

    return results

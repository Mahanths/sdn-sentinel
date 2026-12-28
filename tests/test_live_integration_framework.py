"""Offline unit verification for tests/live_integration gate guards, schemas, and checksums."""

from pathlib import Path
import pytest

from tests.live_integration.clients import compute_onos_checksum
from tests.live_integration.guards.auth_gate import (
    AuthorizationGateError,
    PROJECT_ROOT,
    assert_gate_authorized,
    snapshot_immutable_assets,
    validate_disposable_db_path,
    verify_immutable_assets,
)
from tests.live_integration.runner import main as live_runner_main
from tests.live_integration.schema import (
    AcceptanceLevel,
    RunManifest,
    TestCaseResult,
    TestStatus,
    expected_band_for_trust,
    write_run_artifacts,
)


def test_fail_closed_authorization_gates_and_disposable_db_guard(tmp_path):
    # Preflight requires explicit --read-only
    with pytest.raises(AuthorizationGateError):
        assert_gate_authorized("preflight", None, None, read_only=False)
    assert assert_gate_authorized("preflight", None, None, read_only=True) == 1

    # Mutating modes reject missing gate or owner ack
    for mode in ("single-node-acceptance", "trust-policy", "manual-override", "openflow-verification"):
        with pytest.raises(AuthorizationGateError):
            assert_gate_authorized(mode, None, "OWNER")
        with pytest.raises(AuthorizationGateError):
            assert_gate_authorized(mode, 3, "")
        assert assert_gate_authorized(mode, 3, "OWNER-APPROVED") == 3

    # Three-node requires Gate 4 AND a valid single-node receipt
    with pytest.raises(AuthorizationGateError):
        assert_gate_authorized("three-node-acceptance", 3, "OWNER")
    with pytest.raises(AuthorizationGateError):
        assert_gate_authorized("three-node-acceptance", 4, "OWNER", single_node_receipt=tmp_path / "missing.json")

    receipt = tmp_path / "sn_receipt.json"
    receipt.write_text('{"overall_status": "PASS", "acceptance_levels_verified": ["SINGLE-NODE LIVE TEST VERIFIED"]}')
    assert assert_gate_authorized("three-node-acceptance", 4, "OWNER", single_node_receipt=receipt) == 4

    # FI-27 requires Gate 5 AND separate explicit token
    with pytest.raises(AuthorizationGateError):
        assert_gate_authorized("fi-27", 4, "OWNER", explicit_fi27_token="TOK")
    with pytest.raises(AuthorizationGateError):
        assert_gate_authorized("fi-27", 5, "OWNER", explicit_fi27_token="")
    assert assert_gate_authorized("fi-27", 5, "OWNER", explicit_fi27_token="FI27-APPROVED") == 5

    # Refuses real database, backup, audit log, or frozen workspace paths
    for forbidden in (
        PROJECT_ROOT / "sdnsentinel.db",
        PROJECT_ROOT / "sdnsentinel_pre_rebuild_backup.db",
        PROJECT_ROOT / "logs" / "audit.log",
        PROJECT_ROOT / "models_v2" / "scaler_v2.pkl",
    ):
        with pytest.raises(AuthorizationGateError):
            validate_disposable_db_path(forbidden)

    ok_db = validate_disposable_db_path(tmp_path / "disposable.db")
    assert ok_db == (tmp_path / "disposable.db").resolve()


def test_si_policy_bands_checksum_and_report_generation(tmp_path):
    assert expected_band_for_trust(85) == ("ALLOW", 0, "ALLOW_NORMAL")
    assert expected_band_for_trust(75) == ("RATE_LIMIT", 5000, "RATE_LIMIT_HIGH")
    assert expected_band_for_trust(65) == ("RATE_LIMIT", 1000, "RATE_LIMIT_MEDIUM")
    assert expected_band_for_trust(55) == ("RATE_LIMIT", 512, "RATE_LIMIT_LOW")
    assert expected_band_for_trust(40) == ("ISOLATE", 0, "QUARANTINE")
    assert expected_band_for_trust(20) == ("BLOCK", 0, "HARD_BLOCK")

    # Deterministic 32-bit Java Objects.hash hex checksum format
    chk = compute_onos_checksum("CMD-1", "IDEM-1", "sec-admin", "test")
    assert isinstance(chk, str) and len(chk) > 0 and chk == compute_onos_checksum("CMD-1", "IDEM-1", "sec-admin", "test")

    snap = snapshot_immutable_assets()
    ok_snap, diffs = verify_immutable_assets(snap)
    assert ok_snap and not diffs

    manifest = RunManifest(
        run_id="dryrun",
        mode="preflight",
        target_topology="single-node",
        gate_authorized=1,
        acceptance_levels_verified=[AcceptanceLevel.SOURCE_VERIFIED.value, AcceptanceLevel.OFFLINE_TEST_VERIFIED.value],
        tests=[
            TestCaseResult(
                test_id="PRE-01",
                module="Module A",
                stage="Preflight",
                preconditions=["read-only"],
                input_data={},
                expected_result="ok",
                actual_result="ok",
                evidence_location=str(tmp_path / "environment_preflight.json"),
                status=TestStatus.PASS.value,
            )
        ],
    )
    json_path, md_path = write_run_artifacts(manifest, tmp_path / "ev")
    assert json_path.exists() and md_path.exists()
    assert "SINGLE-NODE LIVE TEST VERIFIED" not in json_path.read_text()

    # Runner CLI refuses unauthorized Gate 3 execution without touching workspace
    rc = live_runner_main(["--mode", "single-node-acceptance", "--evidence-dir", str(tmp_path / "blocked")])
    assert rc == 2


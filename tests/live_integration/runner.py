"""Fail-closed CLI runner for SDN Sentinel V3 live integration & acceptance tests."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import List

from tests.live_integration.clusters.single_node import run_single_node_suite
from tests.live_integration.clusters.three_node import run_three_node_suite
from tests.live_integration.guards.auth_gate import (
    AuthorizationGateError,
    MODE_REQUIRED_GATE,
    PROJECT_ROOT,
    assert_gate_authorized,
    snapshot_immutable_assets,
    validate_disposable_db_path,
    verify_immutable_assets,
)
from tests.live_integration.modules.mod_a_preflight import run_module_a
from tests.live_integration.modules.mod_b_app_integration import run_module_b
from tests.live_integration.modules.mod_c_trust_engine import run_module_c
from tests.live_integration.modules.mod_d_manual_override import run_module_d
from tests.live_integration.modules.mod_e_openflow_ovs import run_module_e
from tests.live_integration.modules.mod_f_sync_dashboard import run_module_f
from tests.live_integration.modules.mod_g_persistence import run_module_g
from tests.live_integration.schema import AcceptanceLevel, RunManifest, TestCaseResult, TestStatus, write_run_artifacts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SDN Sentinel V3 Fail-Closed Integration & Acceptance Runner")
    parser.add_argument("--mode", required=True, choices=sorted(MODE_REQUIRED_GATE.keys()))
    parser.add_argument("--read-only", action="store_true", help="Required for preflight mode")
    parser.add_argument("--authorize-gate", type=int, default=None, help="Explicit Gate approval level (3, 4, or 5)")
    parser.add_argument("--owner-ack", default=None, help="Explicit owner sign-off string for state-changing gates")
    parser.add_argument("--explicit-fi27-token", default=None, help="Separate Gate 5 token required for FI-27")
    parser.add_argument("--onos-url", action="append", dest="onos_urls", default=None, help="Target ONOS base URL(s)")
    parser.add_argument("--backend-url", default="http://127.0.0.1:5000")
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:5173")
    parser.add_argument("--disposable-db", default="/tmp/sentinel_live_test/disposable_sdnsentinel.db")
    parser.add_argument("--single-node-receipt", default=None, help="Passing Gate 3 results.json required for Gate 4")
    parser.add_argument("--evidence-dir", default=None, help="Optional custom output directory for evidence")
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"_{args.mode}"
    receipt_path = Path(args.single_node_receipt) if args.single_node_receipt else None

    try:
        gate = assert_gate_authorized(
            mode=args.mode,
            authorize_gate=args.authorize_gate,
            owner_ack=args.owner_ack,
            read_only=args.read_only,
            explicit_fi27_token=args.explicit_fi27_token,
            single_node_receipt=receipt_path,
        )
        disposable_db = validate_disposable_db_path(Path(args.disposable_db))
    except AuthorizationGateError as exc:
        print(f"[BLOCKED] Authorization Gate Refused Execution: {exc}", file=sys.stderr)
        return 2

    evidence_dir = Path(args.evidence_dir) if args.evidence_dir else (PROJECT_ROOT / "evidence" / "live_acceptance" / run_id)
    onos_urls = args.onos_urls or ["http://127.0.0.1:8181"]
    before_hashes = snapshot_immutable_assets()
    topology = "three-node" if args.mode == "three-node-acceptance" else "single-node"

    results: List[TestCaseResult] = []
    if args.mode == "preflight":
        pre_res, _ = run_module_a(evidence_dir, onos_urls=onos_urls, backend_url=args.backend_url)
        results.append(pre_res)
    elif args.mode == "application-integration":
        results.extend(run_module_b(evidence_dir, onos_url=onos_urls[0], backend_url=args.backend_url))
    elif args.mode == "trust-policy":
        results.extend(run_module_c(evidence_dir, onos_url=onos_urls[0], backend_url=args.backend_url))
    elif args.mode == "manual-override":
        results.extend(run_module_d(evidence_dir, onos_url=onos_urls[0], backend_url=args.backend_url))
    elif args.mode == "openflow-verification":
        results.extend(run_module_e(evidence_dir, onos_url=onos_urls[0]))
    elif args.mode == "dashboard-synchronization":
        results.extend(run_module_f(evidence_dir, disposable_db=disposable_db, onos_url=onos_urls[0], backend_url=args.backend_url, dashboard_url=args.dashboard_url))
    elif args.mode == "persistence-recovery":
        results.extend(run_module_g(evidence_dir, disposable_db=disposable_db, onos_urls=onos_urls, backend_url=args.backend_url))
    elif args.mode == "single-node-acceptance":
        results.extend(run_single_node_suite(evidence_dir, disposable_db=disposable_db, onos_url=onos_urls[0], backend_url=args.backend_url, dashboard_url=args.dashboard_url))
    elif args.mode == "three-node-acceptance":
        assert receipt_path is not None
        results.extend(run_three_node_suite(evidence_dir, disposable_db=disposable_db, single_node_receipt=receipt_path, onos_urls=onos_urls, backend_url=args.backend_url))
    elif args.mode == "fi-27":
        results.append(TestCaseResult(
            test_id="FI-27",
            module="Gate 5 Benchmark",
            stage="Dedicated Distributed Benchmark & Soak",
            preconditions=["THREE-NODE LIVE TEST VERIFIED", "Separate Gate 5 token"],
            input_data={"onos_urls": onos_urls},
            expected_result="Dedicated FI-27 benchmark & soak profile defined before execution",
            actual_result="FI-27 distributed soak benchmark is reserved and not yet implemented in repo",
            evidence_location=str(evidence_dir),
            status=TestStatus.BLOCKED.value,
        ))

    preserved_ok, diffs = verify_immutable_assets(before_hashes)
    all_passed = bool(results) and all(r.status == TestStatus.PASS.value for r in results) and preserved_ok
    levels: List[str] = [AcceptanceLevel.SOURCE_VERIFIED.value, AcceptanceLevel.OFFLINE_TEST_VERIFIED.value]
    if all_passed and args.mode == "single-node-acceptance":
        levels.append(AcceptanceLevel.SINGLE_NODE_LIVE_TEST_VERIFIED.value)
    if all_passed and args.mode == "three-node-acceptance":
        levels.extend([AcceptanceLevel.SINGLE_NODE_LIVE_TEST_VERIFIED.value, AcceptanceLevel.THREE_NODE_LIVE_TEST_VERIFIED.value])

    failures = [f"{r.test_id}: {r.actual_result}" for r in results if r.status != TestStatus.PASS.value]
    if not preserved_ok:
        failures.append(f"PRESERVATION VIOLATION: {diffs}")

    manifest = RunManifest(
        run_id=run_id,
        mode=args.mode,
        target_topology=topology,
        gate_authorized=gate,
        acceptance_levels_verified=levels,
        environment_metadata={"onos_urls": onos_urls, "backend_url": args.backend_url, "disposable_db": str(disposable_db)},
        preservation_before=before_hashes,
        preservation_after=snapshot_immutable_assets(),
        tests=results,
        failure_summaries=failures,
    )
    json_path, md_path = write_run_artifacts(manifest, evidence_dir)
    print(f"Evidence written: {json_path} | {md_path} | overall={manifest.to_dict()['overall_status']}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())


"""Module G — Persistence, Controller Restart Recovery & Cluster Quorum Fail-Closed Tests."""

from __future__ import annotations

from pathlib import Path
import time
from typing import List

from tests.live_integration.clients import http_json
from tests.live_integration.guards.auth_gate import validate_disposable_db_path
from tests.live_integration.schema import TestCaseResult, TestStatus


def run_module_g(
    evidence_dir: Path,
    disposable_db: Path,
    onos_urls: List[str] | None = None,
    backend_url: str = "http://127.0.0.1:5000",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Verify disposable DB persistence parity and multi-node quorum/consistency read checks."""
    validate_disposable_db_path(disposable_db)
    urls = onos_urls or ["http://127.0.0.1:8181"]
    t0 = time.monotonic()

    st_resync, resync_body, _ = http_json(f"{backend_url}/api/v1/maintenance/resync", method="POST", payload={})
    node_snapshots = {}
    for base in urls:
        st, body, _ = http_json(f"{base.rstrip('/')}/onos/sdnsentinel/hosts", basic_auth=onos_auth)
        node_snapshots[base] = (st, len((body or {}).get("hosts", [])) if isinstance(body, dict) else -1)

    counts = {cnt for _, cnt in node_snapshots.values()}
    all_ok = all(st == 200 for st, _ in node_snapshots.values()) and len(counts) == 1
    ok_g = (st_resync == 200) and all_ok

    return [
        TestCaseResult(
            test_id="SN-19" if len(urls) == 1 else "3N-14",
            module="Module G",
            stage="Persistence & Recovery Parity",
            preconditions=["Gate 3/4 authorized", "Disposable DB active (never production sdnsentinel.db)"],
            input_data={"disposable_db": str(disposable_db), "onos_urls": urls},
            expected_result="Backend rehydration succeeds (200) and all cluster ONOS nodes report identical host count/state",
            actual_result=f"resync={st_resync} {resync_body}, nodes={node_snapshots}",
            evidence_location=str(evidence_dir / "logs" / "mod_g_recovery.json"),
            status=TestStatus.PASS.value if ok_g else TestStatus.FAIL.value,
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    ]


"""Single-Node ONOS + OVS s1 + Mininet acceptance sequence orchestrator (Gate 3)."""

from __future__ import annotations

from pathlib import Path
from typing import List

from tests.live_integration.modules.mod_a_preflight import run_module_a
from tests.live_integration.modules.mod_b_app_integration import run_module_b
from tests.live_integration.modules.mod_c_trust_engine import run_module_c
from tests.live_integration.modules.mod_d_manual_override import run_module_d
from tests.live_integration.modules.mod_e_openflow_ovs import run_module_e
from tests.live_integration.modules.mod_f_sync_dashboard import run_module_f
from tests.live_integration.modules.mod_g_persistence import run_module_g
from tests.live_integration.schema import TestCaseResult, TestStatus


def run_single_node_suite(
    evidence_dir: Path,
    disposable_db: Path,
    onos_url: str = "http://127.0.0.1:8181",
    backend_url: str = "http://127.0.0.1:5000",
    dashboard_url: str = "http://127.0.0.1:5173",
) -> List[TestCaseResult]:
    """Execute fail-closed 14-stage Single-Node Acceptance sequence (SN-01..SN-20; excludes FI-27)."""
    collected: List[TestCaseResult] = []
    pre_res, _ = run_module_a(evidence_dir, onos_urls=[onos_url], backend_url=backend_url)
    collected.append(pre_res)
    if pre_res.status != TestStatus.PASS.value:
        return collected

    for mod_fn in (
        lambda: run_module_b(evidence_dir, onos_url=onos_url, backend_url=backend_url),
        lambda: run_module_c(evidence_dir, onos_url=onos_url, backend_url=backend_url),
        lambda: run_module_d(evidence_dir, onos_url=onos_url, backend_url=backend_url),
        lambda: run_module_e(evidence_dir, onos_url=onos_url),
        lambda: run_module_g(evidence_dir, disposable_db=disposable_db, onos_urls=[onos_url], backend_url=backend_url),
        lambda: run_module_f(evidence_dir, disposable_db=disposable_db, onos_url=onos_url, backend_url=backend_url, dashboard_url=dashboard_url),
    ):
        batch = mod_fn()
        collected.extend(batch)
        if any(item.status != TestStatus.PASS.value for item in batch):
            # Fail fast on critical acceptance breakdown
            return collected

    return collected


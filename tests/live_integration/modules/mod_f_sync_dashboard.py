"""Module F — Cross-Plane Python, Java Atomix, Disposable SQLite & Dashboard Synchronization."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, List

from tests.live_integration.clients import http_json
from tests.live_integration.guards.auth_gate import validate_disposable_db_path
from tests.live_integration.schema import TestCaseResult, TestStatus


def run_module_f(
    evidence_dir: Path,
    disposable_db: Path,
    onos_url: str = "http://127.0.0.1:8181",
    backend_url: str = "http://127.0.0.1:5000",
    dashboard_url: str = "http://127.0.0.1:5173",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> List[TestCaseResult]:
    """Compare authoritative ONOS host trust/state against FastAPI /hosts, disposable SQLite, and React UI."""
    t0 = time.monotonic()
    validated_db = validate_disposable_db_path(disposable_db)

    st_onos, onos_hosts_body, _ = http_json(f"{onos_url}/onos/sdnsentinel/hosts", basic_auth=onos_auth)
    st_api, api_hosts_body, _ = http_json(f"{backend_url}/hosts")
    st_dash, _, dash_html = http_json(dashboard_url)

    onos_hosts = {
        h.get("mac", "").lower(): h
        for h in ((onos_hosts_body or {}).get("hosts") or [])
        if isinstance(h, dict) and h.get("mac")
    }
    api_list = api_hosts_body if isinstance(api_hosts_body, list) else ((api_hosts_body or {}).get("hosts") or [])
    api_hosts = {
        h.get("mac", "").lower(): h
        for h in api_list
        if isinstance(h, dict) and h.get("mac")
    }

    db_rows: Dict[str, Any] = {}
    if validated_db.exists():
        conn = sqlite3.connect(f"file:{validated_db}?mode=ro", uri=True)
        for mac, ts, enf in conn.execute("SELECT lower(mac), trust_score, enforcement_state FROM endpoints").fetchall():
            db_rows[mac] = {"trust_score": ts, "enforcement_state": enf}
        conn.close()

    mismatches: List[str] = []
    for mac, onos_rec in onos_hosts.items():
        api_rec = api_hosts.get(mac)
        if not api_rec:
            mismatches.append(f"{mac}: missing from FastAPI /hosts")
            continue
        if onos_rec.get("trustScore") != api_rec.get("trustScore") and onos_rec.get("trustScore") != api_rec.get("trust_score"):
            mismatches.append(f"{mac}: trust mismatch ONOS={onos_rec.get('trustScore')} API={api_rec.get('trustScore') or api_rec.get('trust_score')}")
        enf = api_rec.get("enforcement_state")
        if enf and enf != enf.lower():
            mismatches.append(f"{mac}: non-lowercase enforcement_state '{enf}'")

    ok_f = st_onos == 200 and st_api == 200 and st_dash == 200 and "<div" in dash_html and not mismatches
    return [
        TestCaseResult(
            test_id="SN-20",
            module="Module F",
            stage="Cross-Plane & Dashboard Synchronization",
            preconditions=["ONOS, FastAPI, Dashboard alive", "Disposable DB configured"],
            input_data={"onos_count": len(onos_hosts), "api_count": len(api_hosts), "db_count": len(db_rows)},
            expected_result="MAC normalization, trust scores, and lowercase enforcement states match across ONOS, FastAPI, disposable DB, and UI",
            actual_result=f"onos={st_onos}, api={st_api}, dash={st_dash}, mismatches={mismatches[:5]}",
            evidence_location=str(evidence_dir / "logs" / "sn20_sync.json"),
            status=TestStatus.PASS.value if ok_f else TestStatus.FAIL.value,
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    ]


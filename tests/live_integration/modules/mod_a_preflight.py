"""Module A — Strictly Read-Only Environment Preflight (`environment_preflight.json`)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import importlib
import json
import os
import shutil
import time
from typing import Any, Dict, List

from tests.live_integration.clients import http_json, run_cmd_capture
from tests.live_integration.schema import TestCaseResult, TestStatus


def collect_environment_preflight(
    onos_urls: List[str] | None = None,
    backend_url: str = "http://127.0.0.1:5000",
    dashboard_url: str = "http://127.0.0.1:5173",
    onos_auth: tuple[str, str] = ("onos", "rocks"),
) -> Dict[str, Any]:
    """Run strictly read-only host, container, toolchain, privilege, and GET probes."""
    urls = onos_urls or ["http://127.0.0.1:8181"]
    disk = shutil.disk_usage("/")
    _, free_out, _ = run_cmd_capture(["free", "-m"])
    sudo_rc, _, _ = run_cmd_capture(["sudo", "-n", "true"])
    ovs_rc, _, _ = run_cmd_capture(["ovs-vsctl", "show"])

    deps: Dict[str, str] = {}
    for mod in (
        "pytest", "pytest_asyncio", "anyio", "requests", "httpx",
        "aiohttp", "websockets", "wsproto", "scapy", "psutil",
        "yaml", "sqlalchemy", "fastapi", "uvicorn", "playwright", "selenium",
    ):
        try:
            loaded = importlib.import_module(mod)
            deps[mod] = str(getattr(loaded, "__version__", "installed"))
        except Exception:
            deps[mod] = "MISSING"

    onos_probes: Dict[str, Any] = {}
    for base in urls:
        entry: Dict[str, Any] = {}
        for suffix in (
            "/onos/v1/system",
            "/onos/v1/cluster",
            "/onos/v1/devices",
            "/onos/v1/meters",
            "/onos/v1/hosts",
            "/onos/sdnsentinel/health",
            "/onos/sdnsentinel/health/details",
            "/onos/sdnsentinel/hosts",
            "/onos/sdnsentinel/policies",
            "/onos/sdnsentinel/dashboard/metrics",
            "/onos/sdnsentinel/dashboard/active",
            "/onos/sdnsentinel/assets",
            "/onos/sdnsentinel/telemetry/stats",
            "/onos/sdnsentinel/prediction/history",
        ):
            st, parsed, raw = http_json(f"{base.rstrip('/')}{suffix}", basic_auth=onos_auth)
            entry[suffix] = {
                "status": st,
                "ok": 200 <= st < 300,
                "count": len(parsed[next(iter(parsed))]) if isinstance(parsed, dict) and parsed and isinstance(parsed[next(iter(parsed))], list) else (len(parsed) if isinstance(parsed, list) else None),
                "sample": raw[:220] if st == 0 or st >= 400 else None,
            }
        onos_probes[base] = entry

    backend_probes: Dict[str, Any] = {}
    for suffix in ("/healthz", "/ready", "/health", "/sdn/status"):
        st, _, raw = http_json(f"{backend_url.rstrip('/')}{suffix}")
        backend_probes[suffix] = {"status": st, "ok": 200 <= st < 300, "sample": raw[:200]}

    dash_st, _, _ = http_json(dashboard_url)
    _, docker_ps, _ = run_cmd_capture(["docker", "ps", "-a", "--format", "{{.Names}}|{{.Image}}|{{.Status}}"])
    _, ovs_ver, _ = run_cmd_capture(["ovs-vsctl", "--version"])
    _, mn_ver, _ = run_cmd_capture(["mn", "--version"])

    blockers: List[str] = []
    if disk.free / (1024**3) < 8.0:
        blockers.append(f"Low root disk free space ({disk.free / (1024**3):.2f} GiB); cleanup advised before 3-node cluster.")
    for base, res in onos_probes.items():
        if res["/onos/v1/system"]["status"] == 0:
            blockers.append(f"ONOS unreachable at {base}")
        for ep in ("/onos/sdnsentinel/policies", "/onos/sdnsentinel/dashboard/metrics", "/onos/sdnsentinel/assets"):
            if res[ep]["status"] == 500:
                blockers.append(f"Live ONOS {base}{ep} still returns HTTP 500 (stale OAR without JacksonJsonBodyWriter).")

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "READ_ONLY_PREFLIGHT",
        "toolchain": {
            "java": run_cmd_capture(["sh", "-c", "java -version 2>&1"])[1].splitlines()[:1],
            "maven": run_cmd_capture(["mvn", "-version"])[1].splitlines()[:1],
            "node": run_cmd_capture(["node", "-v"])[1],
            "npm": run_cmd_capture(["npm", "-v"])[1],
            "ovs": ovs_ver.splitlines()[:1],
            "mininet": mn_ver,
        },
        "python_dependencies": deps,
        "resources": {
            "cpu_count": os.cpu_count(),
            "disk_free_gb": round(disk.free / (1024**3), 2),
            "disk_total_gb": round(disk.total / (1024**3), 2),
            "memory": free_out,
        },
        "privileges": {
            "sudo_nopass": sudo_rc == 0,
            "ovs_direct_access": ovs_rc == 0,
        },
        "docker_containers": docker_ps.splitlines() if docker_ps else [],
        "onos_probes": onos_probes,
        "backend_probes": backend_probes,
        "dashboard_reachable": dash_st == 200,
        "blockers": blockers,
    }


def run_module_a(evidence_dir: Path, onos_urls: List[str] | None = None, backend_url: str = "http://127.0.0.1:5000") -> tuple[TestCaseResult, Dict[str, Any]]:
    """Execute read-only Module A preflight and emit environment_preflight.json."""
    t0 = time.monotonic()
    evidence_dir.mkdir(parents=True, exist_ok=True)
    preflight = collect_environment_preflight(onos_urls=onos_urls, backend_url=backend_url)
    out_file = evidence_dir / "environment_preflight.json"
    out_file.write_text(json.dumps(preflight, indent=2) + "\n", encoding="utf-8")
    dur = (time.monotonic() - t0) * 1000.0
    blockers = preflight["blockers"]
    return (
        TestCaseResult(
            test_id="PRE-01",
            module="Module A",
            stage="Environment Preflight",
            preconditions=["Read-only access to local host & endpoints"],
            input_data={"onos_urls": onos_urls or ["http://127.0.0.1:8181"], "backend_url": backend_url},
            expected_result="environment_preflight.json generated with healthy required tools/endpoints",
            actual_result=f"Generated preflight ({len(blockers)} warnings/blockers): {'; '.join(blockers) or 'clean'}",
            evidence_location=str(out_file),
            status=TestStatus.PASS.value if not blockers else TestStatus.BLOCKED.value,
            duration_ms=dur,
        ),
        preflight,
    )


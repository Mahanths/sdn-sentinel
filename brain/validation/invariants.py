#!/usr/bin/env python3
"""
SDN Sentinel — Declarative System Invariants (Phase 1 / Task 1.3)
Defines authoritative invariants for OVS, ONOS, and Backend layers.
Used by both startup and runtime validators to continuously verify system health.
"""

import os
import socket
import subprocess
import requests
from typing import Callable, Tuple, List, Dict, Any, Optional, Sequence, Union
from dataclasses import dataclass
from datetime import datetime, timezone
from brain.bootstrap.controller import (
    locate_karaf_client,
    build_karaf_batch_command,
    validate_karaf_result,
)


def _resolve_onos_auth() -> Optional[Tuple[str, str]]:
    """Resolve ONOS credentials strictly from environment (never hardcoded)."""
    user = (os.environ.get("ONOS_USERNAME") or "").strip()
    pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    return (user, pw) if (user and pw) else None

@dataclass
class Invariant:
    name: str
    category: str
    description: str
    check_fn: Callable[[], Tuple[bool, str]]
    fatal: bool = False

@dataclass
class InvariantResult:
    name: str
    category: str
    passed: bool
    details: str
    timestamp: str

def run_cmd(
    cmd: Union[str, Sequence[str]],
    timeout: int = 5,
    input_text: Optional[str] = None,
) -> Tuple[str, str, int]:
    """Execute a shell command or argument sequence with optional stdin payload."""
    try:
        use_shell = isinstance(cmd, str)
        res = subprocess.run(
            cmd,
            shell=use_shell,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

# =========================================================================
# OVS INVARIANTS
# =========================================================================
def check_ovs_bridge_exists() -> Tuple[bool, str]:
    out, err, code = run_cmd("sudo -n ovs-vsctl br-exists s1")
    if code == 0:
        return True, "Bridge s1 exists"
    return False, f"Bridge s1 missing: {err or 'non-zero return code'}"

def check_ovs_controller_connected() -> Tuple[bool, str]:
    out, err, code = run_cmd("sudo -n ovs-vsctl show")
    if code != 0:
        return False, f"Failed to query ovs-vsctl: {err}"
    if "is_connected: true" in out.lower():
        return True, "OVS controller connected (is_connected: true)"
    return False, "OVS controller disconnected (is_connected not true)"

def check_ovs_fail_mode_secure() -> Tuple[bool, str]:
    out, err, code = run_cmd("sudo -n ovs-vsctl get-fail-mode s1")
    if code == 0 and "secure" in out.lower():
        return True, "Fail mode is set to secure"
    return False, f"Fail mode is not secure (current: '{out}')"

OVS_INVARIANTS = [
    Invariant("bridge_exists", "OVS", "OVS bridge s1 must exist", check_ovs_bridge_exists, fatal=True),
    Invariant("controller_connected", "OVS", "OVS bridge s1 must be connected to controller", check_ovs_controller_connected, fatal=False),
    Invariant("fail_mode_secure", "OVS", "OVS bridge s1 fail-mode must be secure", check_ovs_fail_mode_secure, fatal=True)
]

# =========================================================================
# ONOS INVARIANTS
# =========================================================================
def check_onos_rest_reachable() -> Tuple[bool, str]:
    auth = _resolve_onos_auth()
    if not auth:
        return False, "ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables."
    try:
        resp = requests.get("http://127.0.0.1:8181/onos/v1/applications", auth=auth, timeout=3)
        if resp.status_code == 200:
            return True, "ONOS REST API reachable (HTTP 200)"
        return False, f"ONOS REST API returned HTTP {resp.status_code}"
    except Exception as e:
        return False, f"ONOS REST API connection error: {e}"

def check_onos_port_6653_listening() -> Tuple[bool, str]:
    try:
        with socket.create_connection(("127.0.0.1", 6653), timeout=2):
            return True, "OpenFlow port 6653 accepting TCP connections"
    except Exception as e:
        return False, f"OpenFlow port 6653 unreachable: {e}"

def check_onos_karaf_responsive() -> Tuple[bool, str]:
    try:
        with socket.create_connection(("127.0.0.1", 8101), timeout=1):
            pass
    except Exception:
        return False, "Karaf SSH port 8101 not accepting connections"
    auth = _resolve_onos_auth()
    if not auth:
        return False, "ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables."
    user, pw = auth
    client_path = locate_karaf_client("onos")
    argv, stdin_payload = build_karaf_batch_command("system:name", user, pw, client_path, container="onos")
    out, err, code = run_cmd(argv, timeout=10, input_text=stdin_payload)
    ok, detail = validate_karaf_result(out, err, code, allow_empty=False, secret=pw)
    if not ok:
        return False, detail
    return True, "Karaf SSH administration interface responsive on port 8101"

def check_onos_no_failed_bundles() -> Tuple[bool, str]:
    auth = _resolve_onos_auth()
    if not auth:
        return False, "ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables."
    user, pw = auth
    client_path = locate_karaf_client("onos")
    argv, stdin_payload = build_karaf_batch_command(
        'bundle:list -t 0 | grep -E -i "Failure|Error"',
        user,
        pw,
        client_path,
        container="onos",
    )
    out, err, code = run_cmd(argv, timeout=10, input_text=stdin_payload)
    ok, detail = validate_karaf_result(out, err, code, allow_empty=True, secret=pw)
    if not ok:
        return False, f"Karaf bundle check failed: {detail}"
    if out.strip():
        return False, f"Failed OSGi bundles detected: {out.strip()}"
    return True, "No failed or errored OSGi bundles detected"

ONOS_INVARIANTS = [
    Invariant("rest_reachable", "ONOS", "ONOS REST API must be reachable", check_onos_rest_reachable, fatal=True),
    Invariant("port_6653_listening", "ONOS", "OpenFlow port 6653 must be listening", check_onos_port_6653_listening, fatal=True),
    Invariant("karaf_responsive", "ONOS", "Karaf SSH/client console must be responsive", check_onos_karaf_responsive, fatal=False),
    Invariant("no_failed_bundles", "ONOS", "No OSGi bundles should be in Error/Failed state", check_onos_no_failed_bundles, fatal=False)
]

# =========================================================================
# BACKEND INVARIANTS
# =========================================================================
def check_backend_api_responding() -> Tuple[bool, str]:
    try:
        resp = requests.get("http://127.0.0.1:5000/health", timeout=3)
        if resp.status_code == 200:
            return True, "Backend API responding to /health (HTTP 200)"
        return False, f"Backend API returned HTTP {resp.status_code}"
    except Exception as e:
        return False, f"Backend API unreachable: {e}"

def check_backend_queue_depth() -> Tuple[bool, str]:
    try:
        resp = requests.get("http://127.0.0.1:5000/health", timeout=3)
        if resp.status_code == 200:
            res = resp.json().get("resources", {})
            pq = res.get("policy_queue_depth", 0)
            if pq < 50:
                return True, f"Policy queue depth normal ({pq} < 50)"
            return False, f"Policy queue depth critical ({pq} >= 50)"
        return False, f"Could not check queue depth (HTTP {resp.status_code})"
    except Exception as e:
        return False, f"Queue depth check failed: {e}"

def check_backend_thread_count() -> Tuple[bool, str]:
    try:
        resp = requests.get("http://127.0.0.1:5000/health", timeout=3)
        if resp.status_code == 200:
            res = resp.json().get("resources", {})
            th = res.get("threads", 0)
            if th < 100:
                return True, f"Thread count stable ({th} < 100)"
            return False, f"Thread count excessive ({th} >= 100)"
        return False, f"Could not check thread count (HTTP {resp.status_code})"
    except Exception as e:
        return False, f"Thread count check failed: {e}"

BACKEND_INVARIANTS = [
    Invariant("api_responding", "Backend", "Backend API must respond to health checks", check_backend_api_responding, fatal=True),
    Invariant("queue_depth_normal", "Backend", "Policy enforcement queue depth must be below critical threshold", check_backend_queue_depth, fatal=False),
    Invariant("thread_count_stable", "Backend", "Backend thread count must be stable", check_backend_thread_count, fatal=False)
]

ALL_INVARIANTS = OVS_INVARIANTS + ONOS_INVARIANTS + BACKEND_INVARIANTS

def evaluate_invariants(invariants: List[Invariant] = ALL_INVARIANTS) -> List[InvariantResult]:
    """Evaluates a list of invariants and returns structured results."""
    results = []
    ts = datetime.now(timezone.utc).isoformat() + "Z"
    for inv in invariants:
        try:
            passed, details = inv.check_fn()
        except Exception as e:
            passed, details = False, f"Exception during check: {e}"
        results.append(InvariantResult(
            name=inv.name,
            category=inv.category,
            passed=passed,
            details=details,
            timestamp=ts
        ))
    return results

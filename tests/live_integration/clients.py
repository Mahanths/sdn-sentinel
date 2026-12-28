"""Shared HTTP, ONOS checksum, and OVS/bridge inspection helpers for Modules A-G."""

from __future__ import annotations

import base64
import json
import subprocess
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


def compute_onos_checksum(command_id: str, idempotency_key: str, operator: str, reason: str) -> str:
    """Replicate Java CommandValidator.computeChecksum (Objects.hash -> Integer.toHexString)."""
    def java_str_hash(val: Optional[str]) -> int:
        if val is None:
            return 0
        h = 0
        for ch in val:
            h = (31 * h + ord(ch)) & 0xFFFFFFFF
        return h - 0x100000000 if h >= 0x80000000 else h

    result = 1
    for item in (command_id, idempotency_key, operator, reason):
        result = (31 * result + java_str_hash(item)) & 0xFFFFFFFF
    return format(result, "x")


def http_json(
    url: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    basic_auth: Optional[Tuple[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 5.0,
) -> Tuple[int, Any, str]:
    """Execute HTTP request and parse JSON response cleanly without raising on 4xx/5xx."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method.upper())
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if basic_auth is not None:
        token = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, _try_parse_json(raw), raw
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        return err.code, _try_parse_json(raw), raw
    except Exception as exc:
        return 0, None, str(exc)


def _try_parse_json(raw: str) -> Any:
    if not raw or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def run_cmd_capture(cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    """Run a shell-free command safely with timeout capture."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return -1, "", str(exc)


def ovs_dump_table0_flows(bridge: str = "s1", use_sudo: bool = True) -> Tuple[bool, str]:
    """Capture Table 0 OpenFlow13 rules via non-interactive sudo or direct ovs-ofctl."""
    prefix = ["sudo", "-n"] if use_sudo else []
    rc, out, err = run_cmd_capture([*prefix, "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", bridge, "table=0"])
    if rc == 0:
        return True, out
    return False, err or out


def ovs_dump_meters(bridge: str = "s1", use_sudo: bool = True) -> Tuple[bool, str]:
    """Capture OpenFlow13 meters configured on OVS bridge."""
    prefix = ["sudo", "-n"] if use_sudo else []
    rc, out, err = run_cmd_capture([*prefix, "ovs-ofctl", "-O", "OpenFlow13", "dump-meters", bridge])
    if rc == 0:
        return True, out
    return False, err or out


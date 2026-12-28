#!/usr/bin/env python3
"""
SDN Sentinel — Shared HTTP/Socket Verification Utilities
verification/common/check_http.py

Read-only. No side effects. Safe to run repeatedly.
Never modifies ONOS, OVS, database, config, or services.
"""

import json
import socket
import urllib.request
import urllib.error
from typing import Tuple, Any, Optional


def check_http(
    url: str,
    expected_status: int = 200,
    timeout: int = 4,
    auth: Optional[Tuple[str, str]] = None,
) -> Tuple[bool, int, Optional[dict], str]:
    """
    Perform a GET request and return (passed, status_code, body_dict, detail).
    body_dict is None if the response is not valid JSON.
    """
    try:
        req = urllib.request.Request(url)
        if auth:
            import base64
            creds = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
            req.add_header("Authorization", f"Basic {creds}")

        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except Exception:
                body = None
            passed = (status == expected_status)
            detail = f"HTTP {status}"
            if not passed:
                detail = f"HTTP {status} (expected {expected_status})"
            return passed, status, body, detail

    except urllib.error.HTTPError as e:
        # HTTP errors (4xx, 5xx) still reach here — treat as informative
        passed = (e.code == expected_status)
        detail = f"HTTP {e.code}"
        return passed, e.code, None, detail
    except urllib.error.URLError as e:
        return False, 0, None, f"Connection refused or DNS error: {e.reason}"
    except socket.timeout:
        return False, 0, None, f"Timed out after {timeout}s"
    except Exception as e:
        return False, 0, None, f"Unexpected error: {e}"


def check_port_open(host: str, port: int, timeout: int = 2) -> Tuple[bool, str]:
    """
    Check whether a TCP port accepts connections.
    Returns (passed, detail).
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"TCP {host}:{port} accepting connections"
    except ConnectionRefusedError:
        return False, f"TCP {host}:{port} refused"
    except socket.timeout:
        return False, f"TCP {host}:{port} timed out"
    except Exception as e:
        return False, f"TCP {host}:{port} error: {e}"


def check_websocket_route(host: str = "localhost", port: int = 5000,
                          path: str = "/ws") -> Tuple[bool, str]:
    """
    Verify the WebSocket route is registered on the FastAPI server by performing a handshake.
    """
    import http.client, base64, os
    try:
        conn = http.client.HTTPConnection(host, port, timeout=3)
        key = base64.b64encode(os.urandom(16)).decode('ascii')
        headers = {
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Key": key,
            "Sec-WebSocket-Version": "13"
        }
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        conn.close()
        if status == 101:
            return True, "WS route registered and handshake OK (HTTP 101)"
        elif status in (400, 403, 426):
            return True, f"WS route registered — server returned HTTP {status}"
        elif status == 404:
            return False, f"WS route NOT registered — HTTP 404 returned for {path}"
        else:
            return False, f"Unexpected HTTP {status} for WS route check"
    except Exception as e:
        return False, f"Server unreachable or error: {e}"


def fmt_row(label: str, passed: bool, detail: str, width: int = 26) -> str:
    """Format a single report row."""
    dots = "." * (width - len(label))
    status = "PASS" if passed else "FAIL"
    indicator = "✅" if passed else "❌"
    return f"  {label} {dots} {indicator} {status}   {detail}"

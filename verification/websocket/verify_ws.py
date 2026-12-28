#!/usr/bin/env python3
"""
SDN Sentinel — Phase 1 WebSocket Verification
verification/websocket/verify_ws.py

Read-only. No side effects. Safe to run repeatedly.
Never modifies ONOS, OVS, database, config, or services.

Verifies that the WebSocket endpoint accepts upgrades and returns
HTTP 101 Switching Protocols against:
  1. Direct Backend API (localhost:5000/ws)
  2. Vite Dev Server Proxy (localhost:5173/ws)

Usage:
    python3 verification/websocket/verify_ws.py

Exit codes:
    0 = all checks passed
    1 = one or more checks failed
"""

import sys
import os
import base64
import http.client
from typing import Tuple, List

# ---------------------------------------------------------------------------
# Allow running from project root
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
sys.path.insert(0, _PROJECT_ROOT)

def check_ws_handshake(host: str, port: int, path: str = "/ws", timeout: int = 4) -> Tuple[bool, str]:
    """
    Perform an actual WebSocket upgrade request.
    Verifies that the server returns HTTP 101 Switching Protocols.
    """
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        # Generate random 16-byte key encoded in base64 as required by RFC 6455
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
        reason = resp.reason
        conn.close()
        
        if status == 101:
            return True, f"HTTP 101 Switching Protocols (Handshake successful)"
        else:
            return False, f"HTTP {status} {reason} (Expected 101 Switching Protocols)"
    except ConnectionRefusedError:
        return False, f"Connection refused on {host}:{port}"
    except Exception as e:
        return False, f"Error: {e}"

def fmt_row(label: str, passed: bool, detail: str, width: int = 30) -> str:
    """Format a single report row."""
    dots = "." * max(1, width - len(label))
    indicator = "✅ PASS" if passed else "❌ FAIL"
    return f"  {label} {dots} {indicator}   {detail}"

def main():
    print("=" * 68)
    print("  SDN SENTINEL — Phase 1 WebSocket Verification")
    print("  Read-only. No side effects. Safe to run repeatedly.")
    print("=" * 68)
    print("\n  Verifying WebSocket upgrade handshake (HTTP 101)...\n")

    checks: List[Tuple[str, bool, str]] = []

    # 1. Direct Backend WS check
    ok_5000, detail_5000 = check_ws_handshake("localhost", 5000, "/ws")
    checks.append(("Direct Backend WS (port 5000)", ok_5000, detail_5000))

    # 2. Vite Proxy WS check
    ok_5173, detail_5173 = check_ws_handshake("localhost", 5173, "/ws")
    checks.append(("Vite Proxy WS (port 5173)", ok_5173, detail_5173))

    print("  ── WebSocket Handshake Checks ──")
    total_pass = 0
    total_fail = 0
    for label, passed, detail in checks:
        print(fmt_row(label, passed, detail, width=32))
        if passed:
            total_pass += 1
        else:
            total_fail += 1

    print("\n" + "=" * 68)
    print(f"  Overall Phase 1 Verification: {total_pass} PASS, {total_fail} FAIL")
    print("=" * 68)

    if total_fail > 0:
        print(f"\n  ❌ FAILED CHECKS ({total_fail}):")
        for label, passed, detail in checks:
            if not passed:
                print(f"    • {label}: {detail}")
        print()
        sys.exit(1)
    else:
        print("\n  ✅ Phase 1 WebSocket verification passed successfully!\n")
        sys.exit(0)

if __name__ == "__main__":
    main()

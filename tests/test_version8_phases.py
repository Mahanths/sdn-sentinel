#!/usr/bin/env python3
"""
SDN Sentinel — Version 8.0 Comprehensive Audit Suite
Verifies:
  Phase A+: Rich Asset Profiling, Hostname Learning, Manual Icon Override
  Phase B: Duplicate Alert Suppression Engine (occurrences), Forensic Archiving (archived, archived_at)
  Phase C: Configurable Managed/Hidden Subnets & SOC Operational Settings
"""

import sys
import os
import json
import sqlite3
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

DB_PATH = str(PROJECT_ROOT / "test_sdnsentinel.db")
os.environ["SDN_DB_PATH"] = DB_PATH
TEST_MAC = "ea:56:04:c1:31:3b"

def test_phase_a_rich_profiling():
    print("👉 [PHASE A+] Testing Rich Asset Profiling Schema & Normalization...")
    try:
        from db.models import Host
        columns = [c.name for c in Host.__table__.columns]
        required_cols = [
            "alias", "owner", "tag", "notes", "favorite", "pinned", "hostname",
            "department", "location", "purpose", "serial_number", "asset_id", "manual_icon"
        ]
        missing = [c for c in required_cols if c not in columns]
        if missing:
            print(f"  ❌ FAIL | Host ORM missing columns: {missing}")
            return False

        from brain.api_server import normalize_host_schema
        raw = {"device_id": TEST_MAC, "mac": TEST_MAC}
        norm = normalize_host_schema(raw)
        
        expected = {
            "department": None,
            "location": None,
            "purpose": None,
            "serial_number": None,
            "asset_id": None,
            "manual_icon": None
        }
        for k, v in expected.items():
            if k not in norm or norm[k] != v:
                print(f"  ❌ FAIL | Normalization mismatch for '{k}'")
                return False

        print("  ✅ PASS | Phase A+ Rich Asset Profiling schema & default normalization verified.")
        
    except Exception as e:
        print(f"  ❌ FAIL | Exception in Phase A+ test: {e}")
        return False

def test_phase_b_alert_suppression_and_archiving():
    print("\n👉 [PHASE B] Testing Alert Suppression & Forensic Archiving Schema...")
    try:
        from db.models import Alert
        columns = [c.name for c in Alert.__table__.columns]
        required_cols = ["occurrences", "archived", "archived_at"]
        missing = [c for c in required_cols if c not in columns]
        assert not missing, f"Alert ORM missing columns: {missing}"

        # Test suppression logic via record_alert_in_db
        from brain.api_server import record_alert_in_db
        from brain.database import get_db
        
        test_action = f"TEST_SUPPRESSION_{int(time.time())}"
        ts = time.time()
        
        with get_db() as conn:
            record_alert_in_db(
                conn=conn,
                alert_id=f"test_alert_1_{ts}",
                mac=TEST_MAC,
                alert_type="Security Alert",
                severity="medium",
                message="Automated test alert 1",
                timestamp=ts,
                tx_id="tx_test_1",
                action=test_action,
                status="active",
                resolved=0,
                verification_stage="API_ACCEPTED",
                created_at=ts,
                updated_at=ts,
                completed_at=None
            )
            record_alert_in_db(
                conn=conn,
                alert_id=f"test_alert_2_{ts}",
                mac=TEST_MAC,
                alert_type="Security Alert",
                severity="medium",
                message="Automated test alert 2",
                timestamp=ts + 0.5,
                tx_id="tx_test_2",
                action=test_action,
                status="active",
                resolved=0,
                verification_stage="API_ACCEPTED",
                created_at=ts + 0.5,
                updated_at=ts + 0.5,
                completed_at=None
            )
            conn.commit()

            row = conn.execute(
                "SELECT occurrences, archived FROM alerts WHERE mac=? AND action=? ORDER BY id DESC LIMIT 1",
                (TEST_MAC, test_action)
            ).fetchone()
            
            assert row, "Test alert was not recorded in database."
            occ = row["occurrences"]
            archived = row["archived"]
            assert occ >= 2, f"Alert suppression failed! Expected occurrences >= 2, got {occ}"
            assert archived in (0, False), f"New alert should have archived=0 by default, got {archived}."

        print(f"  ✅ PASS | Phase B Alert Suppression verified (occurrences incremented to {occ}).")
    except Exception as e:
        import pytest
        pytest.fail(f"Exception in Phase B test: {e}")

def test_phase_c_configurable_discovery():
    print("\n👉 [PHASE C] Testing Configurable Discovery & SOC Operational Settings...")
    try:
        from brain.api_server import GLOBAL_CONFIG, ConfigUpdate
        
        required_config_keys = [
            "monitored_subnets", "hidden_subnets",
            "alert_retention_days", "auto_unblock_minutes", "model_sensitivity"
        ]
        missing_keys = [k for k in required_config_keys if k not in GLOBAL_CONFIG]
        if missing_keys:
            print(f"  ❌ FAIL | GLOBAL_CONFIG missing keys: {missing_keys}")
            return False

        # Test Pydantic schema validation
        update_payload = {
            "monitored_subnets": ["10.10.10.0/24", "10.20.20.0/24", "192.168.29.0/24"],
            "hidden_subnets": ["172.16.0.0/12"],
            "alert_retention_days": 60,
            "auto_unblock_minutes": 120,
            "model_sensitivity": "high"
        }
        validated = ConfigUpdate(**update_payload)
        if validated.alert_retention_days != 60 or validated.model_sensitivity != "high":
            print("  ❌ FAIL | ConfigUpdate Pydantic model validation failed.")
            return False

        print("  ✅ PASS | Phase C Configurable Discovery & SOC Settings schema verified.")
        
    except Exception as e:
        print(f"  ❌ FAIL | Exception in Phase C test: {e}")
        return False

def main():
    print("==========================================================================")
    print("🛡️ SDN SENTINEL VERSION 8.0 — COMPREHENSIVE AUDIT SUITE")
    print("==========================================================================")
    
    results = [
        test_phase_a_rich_profiling(),
        test_phase_b_alert_suppression_and_archiving(),
        test_phase_c_configurable_discovery()
    ]
    
    print("\n==========================================================================")
    if all(results):
        print("🎉 [SUCCESS] ALL VERSION 8.0 PHASES (A+, B, C) PASSED AUDIT!")
        sys.exit(0)
    else:
        print("❌ [FAILURE] SOME AUDIT TESTS FAILED.")
        sys.exit(1)

if __name__ == "__main__":
    main()

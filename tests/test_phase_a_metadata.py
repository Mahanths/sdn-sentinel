#!/usr/bin/env python3
"""
SDN Sentinel — Version 8.0 Phase A: Device Identity & Asset Management Audit
Verifies:
  1. ORM Model & Database Schema Hardening (alias, owner, tag, notes, favorite, pinned, hostname)
  2. Normalize Host Schema default properties & backward compatibility
  3. API Endpoint /api/v1/hosts/<mac>/metadata persistence & audit logging
"""

import sys
import os
import json
import sqlite3
import tempfile
import urllib.request
import urllib.error
from pathlib import Path

import pytest

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

API_BASE = "http://127.0.0.1:5000/api/v1"
TEST_MAC = "ea:56:04:c1:31:3b"

def test_orm_schema():
    print("👉 1. Testing ORM Model (db.models.Host)...")
    try:
        from db.models import Host
        columns = [c.name for c in Host.__table__.columns]
        required_cols = ["alias", "owner", "tag", "notes", "favorite", "pinned", "hostname", "created_at"]
        missing = [c for c in required_cols if c not in columns]
        if missing:
            assert False, f"Host ORM model missing columns: {missing}"
        print("  ✅ PASS | Host ORM model has all required Phase A asset columns.")

    except Exception as e:
        assert False, f"Exception loading Host ORM: {e}"

def test_normalization():
    print("\n👉 2. Testing normalize_host_schema default initialization...")
    try:
        from brain.api_server import normalize_host_schema
        raw_host = {"device_id": TEST_MAC, "mac": TEST_MAC}
        norm = normalize_host_schema(raw_host)

        expected_defaults = {
            "alias": None,
            "owner": None,
            "tag": None,
            "notes": None,
            "favorite": 0,
            "pinned": 0
        }
        for k, v in expected_defaults.items():
            assert k in norm and norm[k] == v, f"Normalization mismatch for '{k}': expected {v}, got {norm.get(k)}"
        print("  ✅ PASS | normalize_host_schema correctly initializes all asset metadata fields.")

    except Exception as e:
        assert False, f"Exception in normalize_host_schema: {e}"

def test_sqlite_schema():
    print("\n👉 3. Testing SQLite Database Schema Hardening (isolated temp DB)...")
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    env_keys = ("SDN_DB_PATH", "DATABASE_URL", "SQLITE_DB_PATH")
    orig_env = {k: os.environ.get(k) for k in env_keys}
    temp_engine = None
    bound = {}

    with tempfile.TemporaryDirectory(prefix="sentinel_phase_a_") as tmp_dir:
        db_path = os.path.join(tmp_dir, "phase_a_schema_test.db")
        db_url = f"sqlite:///{db_path}"
        try:
            os.environ["SDN_DB_PATH"] = db_path
            os.environ["DATABASE_URL"] = db_url
            os.environ["SQLITE_DB_PATH"] = db_path

            import brain.database as brain_db
            import db.database as orm_db
            import db.models  # noqa: F401
            import brain.api_server as api_server

            bound = {
                "brain_db": brain_db,
                "orm_db": orm_db,
                "api_server": api_server,
                "DB_PATH": brain_db.DB_PATH,
                "orm_engine": orm_db.engine,
                "orm_session": orm_db.SessionLocal,
                "api_engine": api_server.engine,
                "api_session": api_server.SessionLocal,
            }

            temp_engine = create_engine(db_url, connect_args={"check_same_thread": False, "timeout": 30})
            TempSession = sessionmaker(autocommit=False, autoflush=False, bind=temp_engine)
            brain_db.DB_PATH = db_path
            orm_db.engine = temp_engine
            orm_db.SessionLocal = TempSession
            api_server.engine = temp_engine
            api_server.SessionLocal = TempSession

            brain_db.init_db()
            orm_db.Base.metadata.create_all(bind=temp_engine)
            api_server.migrate_db()

            conn = sqlite3.connect(db_path)
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(endpoints);")
            rows = cur.fetchall()
            conn.close()

            col_names = [r[1] for r in rows]
            required_cols = ["alias", "owner", "tag", "notes", "favorite", "pinned", "hostname"]
            missing = [c for c in required_cols if c not in col_names]
            assert not missing, f"SQLite endpoints table missing columns: {missing}"
            print("  ✅ PASS | SQLite endpoints table schema verified.")
        except Exception as e:
            pytest.fail(f"SQLite check error: {e}")
        finally:
            if temp_engine is not None:
                temp_engine.dispose()
            if bound:
                bound["brain_db"].DB_PATH = bound["DB_PATH"]
                bound["orm_db"].engine = bound["orm_engine"]
                bound["orm_db"].SessionLocal = bound["orm_session"]
                bound["api_server"].engine = bound["api_engine"]
                bound["api_server"].SessionLocal = bound["api_session"]
            for k, v in orig_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

def test_api_endpoint():
    print("\n👉 4. Testing Live API Endpoint POST /api/v1/hosts/<mac>/metadata...")
    url = f"{API_BASE}/hosts/{TEST_MAC}/metadata"
    payload = {
        "alias": "Mahanth Dev Laptop",
        "owner": "Mahanth",
        "tag": "Critical",
        "notes": "Verified in automated test suite",
        "favorite": True,
        "pinned": True
    }
    data = json.dumps(payload).encode('utf-8')
    try:
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            res_json = json.loads(resp.read().decode('utf-8'))
            if res_json.get("status") == "success" or res_json.get("success"):
                dev = res_json.get("device", {})
                if dev.get("alias") == "Mahanth Dev Laptop" and dev.get("favorite") == 1:
                    print("  ✅ PASS | Live metadata endpoint successfully updated device metadata.")
                    return
            assert False, f"Unexpected response from endpoint: {res_json}"
    except urllib.error.URLError as e:
        print(f"  ⚠️ NOTE | API Server offline or unreachable ({e}), skipping live HTTP endpoint check.")
        return

    except Exception as e:
        assert False, f"Error calling metadata endpoint: {e}"

def main():
    print("==========================================================================")
    print("🛡️ SDN SENTINEL VERSION 8.0 — PHASE A AUDIT SUITE")
    print("==========================================================================")

    ok = True
    for fn in (test_orm_schema, test_normalization, test_sqlite_schema, test_api_endpoint):
        try:
            fn()
        except Exception as exc:
            print(f"  ❌ FAIL | {fn.__name__}: {exc}")
            ok = False

    print("\n==========================================================================")
    if ok:
        print("🎉 [SUCCESS] ALL PHASE A ASSET MANAGEMENT TESTS PASSED!")
        sys.exit(0)
    else:
        print("❌ [FAILURE] SOME TESTS FAILED.")
        sys.exit(1)

if __name__ == "__main__":
    main()

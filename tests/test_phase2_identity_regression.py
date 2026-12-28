import os
import sys
import tempfile
import time

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import tests.conftest as _conftest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


def test_backend_identity_regression():
    env_keys = (
        "SDN_DB_PATH",
        "DATABASE_URL",
        "SQLITE_DB_PATH",
        "SENTINEL_RUNTIME_DIR",
        "SENTINEL_LOG_DIR",
    )
    orig_env = {k: os.environ.get(k) for k in env_keys}
    orig_canonical = dict(_conftest._STATE.get("canonical_env", {}))
    guards_bootstrapped_here = False
    temp_engine = None

    bound_modules = {}
    with tempfile.TemporaryDirectory(prefix="sentinel_identity_reg_") as tmp_dir:
        db_path = os.path.join(tmp_dir, "test_sdn.db")
        db_url = f"sqlite:///{db_path}"
        temp_journal_path = os.path.join(tmp_dir, "enforcement_journal.json")
        with open(temp_journal_path, "w", encoding="utf-8") as jf:
            jf.write("[]")

        try:
            if not _conftest._STATE.get("guards_installed"):
                guards_bootstrapped_here = True
                log_dir = os.path.join(tmp_dir, "logs")
                _conftest._STATE["canonical_env"] = {
                    "SENTINEL_RUNTIME_DIR": tmp_dir,
                    "SDN_DB_PATH": db_path,
                    "DATABASE_URL": db_url,
                    "SQLITE_DB_PATH": db_path,
                    "SENTINEL_LOG_DIR": log_dir,
                }
                os.environ["SENTINEL_RUNTIME_DIR"] = tmp_dir
                os.environ["SENTINEL_LOG_DIR"] = log_dir
                _conftest.install_runtime_guards(tmp_dir, subprocess_mode=False)

            os.environ["SDN_DB_PATH"] = db_path
            os.environ["DATABASE_URL"] = db_url
            os.environ["SQLITE_DB_PATH"] = db_path

            import brain.database as brain_db
            import db.database as orm_db
            import db.models  # noqa: F401
            import brain.api_server as api_server

            bound_modules = {
                "brain_db": brain_db,
                "orm_db": orm_db,
                "api_server": api_server,
                "DB_PATH": brain_db.DB_PATH,
                "orm_engine": orm_db.engine,
                "orm_session": orm_db.SessionLocal,
                "api_engine": api_server.engine,
                "api_session": api_server.SessionLocal,
            }

            temp_engine = create_engine(
                db_url,
                connect_args={"check_same_thread": False, "timeout": 30},
            )

            @event.listens_for(temp_engine, "connect")
            def _set_sqlite_pragma(dbapi_connection, _connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=TRUNCATE")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.close()

            TempSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=temp_engine)

            brain_db.DB_PATH = db_path
            orm_db.engine = temp_engine
            orm_db.SessionLocal = TempSessionLocal
            api_server.engine = temp_engine
            api_server.SessionLocal = TempSessionLocal

            # 1. Initialize full V4 isolated schema (never touching project sdnsentinel.db)
            brain_db.init_db()
            orm_db.Base.metadata.create_all(bind=temp_engine)
            api_server.migrate_db()

            # 2. Insert fake rogue device into isolated SQLite endpoints table
            with brain_db.get_db() as conn:
                conn.execute("DELETE FROM endpoints WHERE mac='50:d4:f7:72:be:cd'")
                conn.execute(
                    "INSERT INTO endpoints (mac, ip, vendor, os, trust_score, created_at, updated_at, trust_history) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        "50:d4:f7:72:be:cd",
                        "10.10.10.254",
                        "Generic",
                        "Unknown",
                        70.0,
                        time.time(),
                        time.time(),
                        '[{"score": 70.0, "label": "Initial", "timestamp": 123456}]',
                    ),
                )

            # 3. Instantiate SOCStore against isolated journal & DB
            server = api_server.SOCStore(journal_path=temp_journal_path)
            server.hydrate_from_db()

            # 4. Assert rogue device did NOT enter live memory
            assert "50:d4:f7:72:be:cd" not in server.devices, (
                "Rogue device leaked into live memory via hydrate_from_db!"
            )
            assert "10.10.10.254" not in server.ip_device_map, (
                "Rogue IP leaked into live memory via hydrate_from_db!"
            )

            # 5. Assert local SQLite hydration never manufactures or backfills trust without ONOS
            server._load_or_create_device(
                "50:d4:f7:72:be:cd",
                "50:d4:f7:72:be:cd",
                "10.10.10.254",
                "Generic",
                "Unknown",
            )
            assert "50:d4:f7:72:be:cd" in server.devices, (
                "_load_or_create_device failed to populate live memory!"
            )
            dev = server.devices["50:d4:f7:72:be:cd"]
            assert dev["trust_score"] is None, (
                f"Local SQLite must not invent authoritative trust score; got {dev['trust_score']!r}"
            )
            assert dev.get("trust_authoritative_source") is None, (
                f"Expected trust_authoritative_source=None before ONOS sync; got {dev.get('trust_authoritative_source')!r}"
            )

            # 6. Positive assertion: authoritative ONOS sync populates trust_score & source
            onos_mac = "02:00:00:aa:bb:cc"
            server.sync_onos_host(
                mac=onos_mac,
                ip="10.10.10.200",
                vendor="Generic",
                os_info="Unknown",
                trust_score=88.0,
                status="ALLOW",
                trust_tier="trusted",
            )
            assert onos_mac in server.devices, "sync_onos_host failed to register ONOS host!"
            onos_dev = server.devices[onos_mac]
            assert onos_dev["trust_score"] == 88.0, (
                f"Expected ONOS-authoritative trust_score=88.0; got {onos_dev['trust_score']!r}"
            )
            assert onos_dev.get("trust_authoritative_source") == "onos", (
                f"Expected trust_authoritative_source='onos'; got {onos_dev.get('trust_authoritative_source')!r}"
            )

            # 7. Test consistency audit executes cleanly
            server.audit_enforcement_consistency()
        finally:
            if temp_engine is not None:
                temp_engine.dispose()
            if bound_modules:
                bound_modules["brain_db"].DB_PATH = bound_modules["DB_PATH"]
                bound_modules["orm_db"].engine = bound_modules["orm_engine"]
                bound_modules["orm_db"].SessionLocal = bound_modules["orm_session"]
                bound_modules["api_server"].engine = bound_modules["api_engine"]
                bound_modules["api_server"].SessionLocal = bound_modules["api_session"]
            _conftest._STATE["canonical_env"] = orig_canonical
            for k, old_val in orig_env.items():
                if old_val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old_val
            if guards_bootstrapped_here:
                _conftest._restore_runtime_guards()


if __name__ == "__main__":
    test_backend_identity_regression()
    print("ALL BACKEND IDENTITY REGRESSION TESTS PASSED.")

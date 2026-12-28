import sqlite3
from contextlib import contextmanager

import os
DB_PATH = os.environ.get("SDN_DB_PATH", "/home/mahanth-s/sdnproject/sdnsentinel.db")

@contextmanager
def get_db():
    conn = sqlite3.connect(
        DB_PATH,
        timeout=30.0,
        check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        yield conn
    finally:
        conn.close()

def get_db_conn():
    """FastAPI generator dependency (no contextmanager)"""
    conn = sqlite3.connect(
        DB_PATH,
        timeout=30.0,
        check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    import os
    if os.path.exists(DB_PATH):
        try:
            conn = sqlite3.connect(DB_PATH)
            res = conn.execute("PRAGMA integrity_check;").fetchone()
            conn.close()
            if not res or res[0] != "ok":
                raise sqlite3.DatabaseError(f"Integrity check failed: {res}")
        except Exception as integrity_err:
            import sys
            print(f"⚠️ SQLite database is malformed or corrupt: {integrity_err}. Backing up and rebuilding...", file=sys.stderr)
            backup_path = "/home/mahanth-s/sdnproject/sdnsentinel_corrupt_backup.db"
            if os.path.exists(backup_path):
                try: os.remove(backup_path)
                except: pass
            try:
                os.rename(DB_PATH, backup_path)
                print(f"💾 Corrupt database backed up to {backup_path}", file=sys.stderr)
            except Exception as rename_err:
                print(f"❌ Failed to backup corrupt database: {rename_err}", file=sys.stderr)
                try: os.remove(DB_PATH)
                except: pass
                
    with get_db() as conn:
        try:
            conn.execute("PRAGMA journal_mode=TRUNCATE")
        except Exception as e:
            print(f"⚠️ Could not set journal mode: {e}")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.executescript("""
            -- V4 Schema Redesign
            
            CREATE TABLE IF NOT EXISTS infrastructure (
                mac           TEXT PRIMARY KEY,
                ip            TEXT,
                hostname      TEXT,
                vendor        TEXT,
                role          TEXT DEFAULT 'infrastructure',
                last_seen     REAL DEFAULT 0,
                created_at    REAL DEFAULT 0
            );
            
            CREATE TABLE IF NOT EXISTS endpoints (
                mac           TEXT PRIMARY KEY,
                host_uuid     TEXT UNIQUE,
                ip            TEXT NOT NULL CHECK(ip <> ''),
                hostname      TEXT,
                vendor        TEXT,
                os            TEXT DEFAULT 'Unknown',
                manual_action TEXT DEFAULT NULL,
                packet_count  INTEGER DEFAULT 0,
                byte_count    INTEGER DEFAULT 0,
                flow_count    INTEGER DEFAULT 0,
                last_seen     REAL DEFAULT 0,
                created_at    REAL DEFAULT 0,
                updated_at    REAL DEFAULT 0,
                alias         TEXT DEFAULT NULL,
                owner         TEXT DEFAULT NULL,
                tag           TEXT DEFAULT NULL,
                notes         TEXT DEFAULT NULL,
                favorite      INTEGER DEFAULT 0,
                pinned        INTEGER DEFAULT 0,
                environment   TEXT DEFAULT 'PRODUCTION',
                discovery_method TEXT DEFAULT 'FLOW',
                version       INTEGER DEFAULT 1,
                lifecycle_state TEXT DEFAULT 'DISCOVERED',
                execution_id  TEXT DEFAULT NULL,
                UNIQUE(ip)
            );
            
            CREATE TABLE IF NOT EXISTS trust_history (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                mac           TEXT,
                trust_score   REAL,
                highest       REAL,
                lowest        REAL,
                average       REAL,
                version       INTEGER,
                reason        TEXT,
                updated_at    REAL,
                FOREIGN KEY(mac) REFERENCES endpoints(mac) ON DELETE CASCADE
            );
            
            CREATE TABLE IF NOT EXISTS enforcement_history (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                mac           TEXT,
                action        TEXT,
                status        TEXT,
                tx_id         TEXT,
                timestamp     REAL,
                details       TEXT
            );
            
            CREATE TABLE IF NOT EXISTS discovery_cache (
                mac           TEXT PRIMARY KEY,
                ip            TEXT,
                discovered_at REAL,
                last_seen     REAL,
                is_managed    INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS flows (
                id               TEXT PRIMARY KEY,
                src_ip           TEXT,
                dst_ip           TEXT,
                src_mac          TEXT,
                dst_mac          TEXT,
                protocol         TEXT,
                anomaly_score    REAL,
                prediction_label TEXT,
                confidence       REAL,
                timestamp        REAL
            );
            
            CREATE TABLE IF NOT EXISTS alerts (
                id               TEXT PRIMARY KEY,
                mac              TEXT,
                alert_type       TEXT,
                severity         TEXT,
                message          TEXT,
                timestamp        REAL,
                tx_id            TEXT,
                action           TEXT,
                status           TEXT DEFAULT 'RUNNING',
                resolved         INTEGER DEFAULT 0,
                verification_stage TEXT DEFAULT 'API_ACCEPTED',
                created_at       REAL,
                updated_at       REAL,
                completed_at     REAL
            );
            
            CREATE TABLE IF NOT EXISTS policies (
                id         TEXT PRIMARY KEY,
                target_mac TEXT,
                action     TEXT,
                priority   INTEGER,
                active     INTEGER DEFAULT 1,
                created_at REAL,
                expires_at REAL
            );
            
            CREATE TABLE IF NOT EXISTS audit_logs (
                id         TEXT PRIMARY KEY,
                mac        TEXT,
                alert_type TEXT,
                severity   TEXT,
                message    TEXT,
                timestamp  REAL
            );
            
            CREATE INDEX IF NOT EXISTS idx_endpoints_ip ON endpoints(ip);
            CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_trust_history_mac ON trust_history(mac);
            CREATE INDEX IF NOT EXISTS idx_enforcement_history_mac ON enforcement_history(mac);
        """)
        conn.commit()

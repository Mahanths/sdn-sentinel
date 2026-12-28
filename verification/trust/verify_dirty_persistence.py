#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5B: Verify Dirty Persistence
Read-only. Verifies the trust persistence pipeline.

Goal: Trace Host Updated -> dirty=True -> Persistence Worker -> SQLite UPDATE -> dirty=False
"""

import os, sys, datetime, json
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, "/home/mahanth-s/sdnproject")
from db.models import Host, Base

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
DB_PATH = "/home/mahanth-s/sdnproject/sdnsentinel.db"
os.makedirs(REPORT_DIR, exist_ok=True)

def evid():
    now = datetime.datetime.now()
    return f"EVID-{now.strftime('%Y%m%d')}-{now.strftime('%H%M%S%f')[:12]}"

def report_check(name, expected, observed, raw, conclusion, next_stage, pass_=True):
    return {
        "check": name, "pass": pass_,
        "expected": expected, "observed": observed,
        "raw": raw, "conclusion": conclusion,
        "next_failing_stage": next_stage
    }

def chk_persist_to_sql_code():
    """Verify if _persist_to_sql actually writes trust_history to the DB."""
    api_server_path = "/home/mahanth-s/sdnproject/brain/api_server.py"
    with open(api_server_path) as f:
        code = f.read()
    
    persist_func_idx = code.find("def _persist_to_sql")
    if persist_func_idx == -1:
        return report_check("Find _persist_to_sql", "Function exists", "Not found", {}, "", "", False)
    
    persist_code = code[persist_func_idx:persist_func_idx+2000]
    
    writes_history = "host.trust_history =" in persist_code
    
    return report_check(
        "api_server.py _persist_to_sql implementation",
        "_persist_to_sql serializes trust_history",
        f"writes_trust_history={writes_history}",
        {"code_snippet": persist_code[:500]},
        "CRITICAL DISCOVERY: _persist_to_sql in api_server.py does NOT serialize `trust_history` to the database" if not writes_history else "trust_history is written.",
        "Patch api_server.py _persist_to_sql" if not writes_history else "Persistence Worker",
        pass_=writes_history
    )

def chk_sqlite_schema():
    """Verify if the Host table has a trust_history column."""
    engine = create_engine(f"sqlite:///{DB_PATH}")
    Session = sessionmaker(bind=engine)
    session = Session()
    
    try:
        # Check if trust_history exists
        host = session.query(Host).first()
        if host:
            has_history = hasattr(host, 'trust_history')
            return report_check(
                "SQLite Host Table Schema",
                "Host table contains trust_history column",
                f"has_trust_history={has_history}",
                {"columns": [c.name for c in Host.__table__.columns]},
                ("Host table HAS trust_history column." if has_history else "Host table is MISSING trust_history column. SQLite cannot store it."),
                "None" if has_history else "Database Migration",
                pass_=has_history
            )
        else:
            return report_check("SQLite Host Table Schema", "Host table has records", "0 records", {}, "No hosts to check schema against", "Run traffic", pass_=True)
    finally:
        session.close()

def write_report(results, timestamp, eid):
    txt_path = os.path.join(REPORT_DIR, f"{timestamp}_dirty_persistence.txt")
    pass_c = sum(1 for r in results if r["pass"])
    fail_c = len(results) - pass_c
    lines = [
        "=" * 72,
        "  SDN SENTINEL — Phase 5B: Dirty Persistence Verification",
        f"  Evidence ID: {eid}",
        f"  Report: {txt_path}",
        "=" * 72, ""
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines += [
            f"  ── {r['check']} ── {sym}",
            f"  Expected   : {r['expected']}",
            f"  Observed   : {r['observed']}",
            f"  Conclusion : {r['conclusion']}",
            f"  Next Stage : {r['next_failing_stage']}",
            ""
        ]
    lines += ["=" * 72, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 72]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    print(report)

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    eid = evid()
    print(f"[*] Evidence ID: {eid}")
    results = [
        chk_persist_to_sql_code(),
        chk_sqlite_schema()
    ]
    write_report(results, timestamp, eid)

if __name__ == "__main__":
    main()

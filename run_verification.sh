#!/bin/bash
echo "=== SDN Sentinel Post-Remediation Verification ==="
DB_FILE="/home/mahanth-s/sdnproject/sdnsentinel.db"

# 1. DB Isolation Check
echo "[1] Database Isolation Check"
STAT_BEFORE=$(stat -c %Y "$DB_FILE" 2>/dev/null || echo "0")
echo "Timestamp Before: $STAT_BEFORE"

# Run tests
export PYTHONPATH=/home/mahanth-s/sdnproject
python3 tests/audit_phase4_runtime.py > /dev/null 2>&1
python3 tests/audit_bug013_lifecycle.py > /dev/null 2>&1
python3 tests/audit_5way_consistency.py > /dev/null 2>&1
python3 tests/test_ui_persistence.py > /dev/null 2>&1
python3 tests/test_version8_phases.py > /dev/null 2>&1
python3 tests/test_phase_a_metadata.py > /dev/null 2>&1

STAT_AFTER=$(stat -c %Y "$DB_FILE" 2>/dev/null || echo "0")
echo "Timestamp After : $STAT_AFTER"
if [ "$STAT_BEFORE" == "$STAT_AFTER" ]; then
    echo "✅ PASS: Production Database was NOT mutated."
else
    echo "❌ FAIL: Production Database was mutated!"
fi

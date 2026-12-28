#!/bin/bash
# SDN Sentinel — Phase 3 Standalone Runner
set -e
PY="python3"
if [ -x "./venv/bin/python3" ]; then
    PY="env PYTHONPATH=. ./venv/bin/python3"
fi
TARGET=${1:-"ea:56:04:c1:31:3b"}
EXPECTED=${2:-"NORMAL"}
TRUST=${3:-"70.0"}
echo "=========================================================================="
echo "🚀 [PHASE 3] 5-Way System Consistency Verification ($TARGET -> $EXPECTED)"
echo "=========================================================================="
$PY tests/audit_5way_consistency.py "$TARGET" "$EXPECTED" "$TRUST"
echo "🎉 [PHASE 3] Completed successfully."

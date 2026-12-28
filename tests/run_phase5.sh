#!/bin/bash
# SDN Sentinel — Phase 5 Standalone Runner
set -e
PY="python3"
if [ -x "./venv/bin/python3" ]; then
    PY="env PYTHONPATH=. ./venv/bin/python3"
fi
DURATION=${1:-"0.1"}
echo "=========================================================================="
echo "🚀 [PHASE 5] 60-Minute Resource & Memory Growth Monitor ($DURATION mins)"
echo "=========================================================================="
$PY tests/audit_resource_monitor.py "$DURATION"
echo "🎉 [PHASE 5] Completed successfully."

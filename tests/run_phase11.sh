#!/bin/bash
# SDN Sentinel — Phase 11 Standalone Runner
set -e
PY="python3"
if [ -x "./venv/bin/python3" ]; then
    PY="env PYTHONPATH=. ./venv/bin/python3"
fi
echo "=========================================================================="
echo "🚀 [PHASE 11] Complete 12-Layer Bidirectional Enforcement Audit"
echo "=========================================================================="
$PY tests/audit_enforcement_12layers.py
echo "🎉 [PHASE 11] Completed successfully."

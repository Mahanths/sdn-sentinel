#!/bin/bash
# SDN Sentinel — Phase 12 Standalone Runner
set -e
PY="python3"
if [ -x "./venv/bin/python3" ]; then
    PY="env PYTHONPATH=. ./venv/bin/python3"
fi
echo "=========================================================================="
echo "🚀 [PHASE 12] Negative Security & Injection Fuzzing Audit"
echo "=========================================================================="
$PY tests/audit_fuzzing_security.py
echo "🎉 [PHASE 12] Completed successfully."

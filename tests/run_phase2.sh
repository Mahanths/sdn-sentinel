#!/bin/bash
# SDN Sentinel — Phase 2 Standalone Runner
set -e
PY="python3"
if [ -x "./venv/bin/python3" ]; then
    PY="env PYTHONPATH=. ./venv/bin/python3"
fi
echo "=========================================================================="
echo "🚀 [PHASE 2] Simultaneous Packet-Level Data Plane Validation"
echo "=========================================================================="
$PY tests/audit_pcap_validator.py
echo "🎉 [PHASE 2] Completed successfully."

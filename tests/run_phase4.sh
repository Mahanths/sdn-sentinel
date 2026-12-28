#!/bin/bash
# SDN Sentinel — Phase 4 Standalone Runner
set -e
echo "=========================================================================="
echo "🚀 [PHASE 4] Crash Resilience & RTO Measurement SLA (<5s)"
echo "=========================================================================="
bash tests/audit_crash_resilience.sh
echo "🎉 [PHASE 4] Completed successfully."

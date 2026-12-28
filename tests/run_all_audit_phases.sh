#!/bin/bash
# SDN Sentinel — Master Execution Harness (v6.0.3)
# Runs Phases 2 through 12 sequentially, halts immediately on any defect (Fail-Fast Rule).

set -e

PY="python3"
if [ -x "./venv/bin/python3" ]; then
    PY="env PYTHONPATH=. ./venv/bin/python3"
fi

echo "=========================================================================="
echo "🚀 [MASTER AUDIT] Starting SDN Sentinel Production Validation Campaign"
echo "=========================================================================="

mkdir -p evidence/production_audit

echo ""
echo "--- [PREPARATION] Isolating Environment & Starting Application Stack ---"
./scripts/isolate_test_env.sh > /dev/null 2>&1 || true
./start_project.sh > evidence/production_audit/master_startup.log 2>&1

trap "./stop_project.sh > /dev/null 2>&1 || true" EXIT

echo ""
bash tests/run_phase2.sh

echo ""
bash tests/run_phase3.sh

echo ""
bash tests/run_phase4.sh

echo ""
bash tests/run_phase5.sh

echo ""
bash tests/run_phase11.sh

echo ""
bash tests/run_phase12.sh

echo ""
bash tests/run_unit_tests.sh

echo "=========================================================================="
echo "🎉 ALL AUTOMATED VALIDATION PHASES COMPLETED SUCCESSFULLY!"
echo "=========================================================================="

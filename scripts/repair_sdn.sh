#!/usr/bin/env bash
# SDN Sentinel — Thin Declarative Repair Wrapper (Phase 4 / Task 4.3)
# Replaces ad-hoc recovery scripting with targeted declarative repair plans.
PYTHON_CMD="python3"
if [ -f "./venv/bin/python3" ]; then
    PYTHON_CMD="./venv/bin/python3"
elif [ -f "../venv/bin/python3" ]; then
    PYTHON_CMD="../venv/bin/python3"
fi
exec env PYTHONPATH="${PYTHONPATH}:.:.." "$PYTHON_CMD" -u -m brain.recovery.repair "$@"

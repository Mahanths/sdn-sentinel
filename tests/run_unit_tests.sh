#!/bin/bash
# SDN Sentinel — Unit & Regression Suite Isolated Pytest Runner
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PYTEST_BIN="$REPO_ROOT/venv/bin/pytest"
if [ ! -x "$PYTEST_BIN" ]; then
    echo "ERROR: Required isolated pytest runner not executable at $PYTEST_BIN; refusing unsafe unittest fallback." >&2
    exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sentinel_pytest_XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=========================================================================="
echo "🚀 [UNIT SUITE] Running Isolated Pytest Suite (tests/conftest.py active)"
echo "=========================================================================="

if [ "$#" -gt 0 ]; then
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT" "$PYTEST_BIN" \
        --basetemp="$TMP_DIR/basetemp" \
        -o "cache_dir=$TMP_DIR/cache" \
        "$@"
else
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT" "$PYTEST_BIN" \
        --basetemp="$TMP_DIR/basetemp" \
        -o "cache_dir=$TMP_DIR/cache" \
        tests
fi

echo "🎉 [UNIT SUITE] Completed successfully."

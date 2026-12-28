#!/bin/bash
# SDN Sentinel — Privilege Validation Regression Test (BUG-011 / Phase 0)
# Asserts positive preflight validation when non-interactive sudo is available.

set -e

echo "=== [REGRESSION-AUDIT] Testing BUG-011 Privilege Preflight ==="
if bash ./scripts/check_privileges.sh > /dev/null 2>&1; then
    echo "✅ [PRIVILEGE-REGRESSION] check_privileges.sh PASSED correctly."
else
    echo "❌ [PRIVILEGE-REGRESSION] check_privileges.sh FAILED!"
    exit 1
fi

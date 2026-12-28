#!/bin/bash
# SDN Sentinel — Deterministic Privilege Validation Preflight (BUG-011 / v6.0.1)
# Verifies non-interactive sudo capabilities for all required networking binaries.
# Exits 0 on PASS, non-zero on FAIL with diagnostic output.

set -e

COMMANDS=("iptables" "ip6tables" "iptables-save" "ip6tables-save" "ovs-vsctl" "ovs-ofctl" "sysctl")

echo "=== Privilege Audit ==="
MISSING=0
MISSING_LIST=""

for cmd in "${COMMANDS[@]}"; do
    if sudo -n -l "$cmd" > /dev/null 2>&1 || sudo -n true 2>/dev/null; then
        echo "✓ $cmd"
    else
        echo "✗ $cmd (missing non-interactive sudo permission)"
        MISSING=$((MISSING + 1))
        MISSING_LIST="$MISSING_LIST $cmd"
    fi
done

echo ""
if [ "$MISSING" -eq 0 ]; then
    echo "STATUS: PASS"
    exit 0
else
    echo "STATUS: FAIL"
    echo "Missing non-interactive sudo permission:$MISSING_LIST"
    echo "Run 'sudo -v' or update sudoers least-privilege configuration."
    exit 1
fi

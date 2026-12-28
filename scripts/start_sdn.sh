#!/usr/bin/env bash
# SDN Sentinel — Thin Infrastructure Bootstrap Wrapper (Phase 4 / Task 4.3, Workstream B)
# Replaces ad-hoc shell scripting with idempotent Python infrastructure manager.
# Notes:
#   - Does NOT touch OVS fail_mode (fail_mode=secure must only be enforced by OVS/ONOS
#     control-plane bootstrap alongside the baseline NORMAL flow).
#   - Ensures runtime ownership stays with $SENTINEL_APP_USER (default: mahanth-s)
#     when invoked as root (e.g., via sdn-sentinel.service or sudo).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_USER="${SENTINEL_APP_USER:-mahanth-s}"
RUNTIME_DIR="${SENTINEL_RUNTIME_DIR:-$REPO_ROOT/runtime}"

PYTHON_CMD="python3"
if [ -f "./venv/bin/python3" ]; then
    PYTHON_CMD="./venv/bin/python3"
elif [ -f "../venv/bin/python3" ]; then
    PYTHON_CMD="../venv/bin/python3"
fi

# When running inside sdn-sentinel.service, avoid systemctl restart dnsmasq deadlock.
if [ -r /proc/self/cgroup ] && grep -q 'sdn-sentinel\.service' /proc/self/cgroup 2>/dev/null; then
    export SENTINEL_IN_SYSTEMD=1
fi
export SENTINEL_APP_USER="$APP_USER"
# Default: attach physical ingress NIC (e.g. enx00e04c3a1890) to s1 on startup.
# Pass SENTINEL_ATTACH_PHYSICAL_INGRESS=0 explicitly to leave it detached.
export SENTINEL_ATTACH_PHYSICAL_INGRESS="${SENTINEL_ATTACH_PHYSICAL_INGRESS:-1}"

fix_runtime_ownership() {
    if [ "$(id -u)" -ne 0 ]; then
        return 0
    fi
    if ! printf '%s' "$APP_USER" | grep -Eq '^[a-z_][a-z0-9_-]*$'; then
        echo "WARNING: Invalid SENTINEL_APP_USER='$APP_USER'; skipping runtime chown." >&2
        return 0
    fi
    local app_group
    if ! app_group="$(id -gn "$APP_USER" 2>/dev/null)"; then
        echo "WARNING: User '$APP_USER' not found; skipping runtime chown." >&2
        return 0
    fi
    local f
    for f in \
        "$RUNTIME_DIR/sdn_state.json" \
        "$RUNTIME_DIR/onos_ready.json" \
        "$RUNTIME_DIR/report.json" \
        "$RUNTIME_DIR/report.txt"
    do
        if [ -f "$f" ] && [ ! -L "$f" ]; then
            chown -h "$APP_USER:$app_group" "$f" || \
                echo "WARNING: Failed chown $APP_USER:$app_group $f" >&2
        fi
    done
}

set +e
env PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}.:.." "$PYTHON_CMD" -u -m brain.bootstrap.infrastructure "$@"
RC=$?
set -e

fix_runtime_ownership
exit "$RC"

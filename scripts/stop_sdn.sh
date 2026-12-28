#!/bin/bash
# SDN Sentinel — Infrastructure Layer Shutdown Script
# Restores OVS fail-safe behavior and cleans up temporary routing/NAT.

echo "=== Stopping SDN Sentinel Infrastructure Setup ==="

pkill -f '[b]rain/api_server.py' || true

# 1. Restore OVS fail-mode to standalone for safety
if sudo ovs-vsctl br-exists s1 >/dev/null 2>&1; then
    echo "🔒 Resetting OVS fail_mode to standalone..."
    sudo ovs-vsctl set-fail-mode s1 standalone
fi

# 1.5 Stop Sentinel-owned dnsmasq before deleting ovs-router
DNSMASQ_STOP_RC=0
DNSMASQ_CONF_PATH="${DNSMASQ_CONF:-/etc/dnsmasq.conf}"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet dnsmasq 2>/dev/null; then
    if [ -r "$DNSMASQ_CONF_PATH" ] && grep -qE '^[[:space:]]*interface=ovs-router([[:space:]]|$)' "$DNSMASQ_CONF_PATH" 2>/dev/null; then
        echo "🛑 Stopping Sentinel-owned dnsmasq service..."
        if sudo systemctl stop dnsmasq; then
            :
        else
            DNSMASQ_STOP_RC=$?
            echo "❌ Failed to stop Sentinel-owned dnsmasq service (exit $DNSMASQ_STOP_RC)." >&2
        fi
    else
        echo "ℹ️  dnsmasq is active without interface=ovs-router in $DNSMASQ_CONF_PATH; leaving host dnsmasq untouched."
    fi
fi

# 2. Delete the ovs-router / ovs-wan veth pair
echo "🌐 Cleaning up veth interfaces..."
sudo ip link del ovs-router 2>/dev/null || true
sudo ip link del ovs-wan 2>/dev/null || true

# 3. Clean up OVS port
if sudo ovs-vsctl br-exists s1 >/dev/null 2>&1; then
    sudo ovs-vsctl del-port s1 ovs-wan 2>/dev/null || true
fi

# 4. Clean up iptables NAT, FORWARD, Isolation rules & restore trustworthy IPv6 baseline
echo "🛡️  Cleaning up Sentinel firewall rules..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN=""
if [ -x "$REPO_ROOT/.venv/bin/python3" ]; then
    PYTHON_BIN="$REPO_ROOT/.venv/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
fi

WAN_IF=""
if [ -n "$PYTHON_BIN" ]; then
    WAN_IF=$("$PYTHON_BIN" -c 'import json; print(json.load(open("'"$REPO_ROOT"'/config.json")).get("wan_interface", ""))' 2>/dev/null || true)
fi
if [ -z "$WAN_IF" ]; then
    WAN_IF=$(ip route | awk '/default/ {print $5; exit}')
fi
WAN_IF="${WAN_IF:-ens33}"

FW_UNLOAD_RC=0
if [ -n "$PYTHON_BIN" ] && [ -f "$REPO_ROOT/brain/bootstrap/infrastructure.py" ]; then
    sudo "$PYTHON_BIN" "$REPO_ROOT/brain/bootstrap/infrastructure.py" --unload-firewall || FW_UNLOAD_RC=$?
else
    # Symmetric WAN-aware NAT/FORWARD fallback & Sentinel chain detach (never guesses ip6tables FORWARD policy)
    while sudo iptables -t nat -D POSTROUTING -s 10.10.10.0/24 -o "$WAN_IF" -j MASQUERADE 2>/dev/null; do :; done
    while sudo iptables -D FORWARD -i ovs-router -o "$WAN_IF" -j ACCEPT 2>/dev/null; do :; done
    while sudo iptables -D FORWARD -i "$WAN_IF" -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
    while sudo iptables -D FORWARD -i "$WAN_IF" -o ovs-router -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do :; done
    for bin in iptables ip6tables; do
        while sudo "$bin" -D DOCKER-USER -j SENTINEL-DOCKER-USER 2>/dev/null; do :; done
        while sudo "$bin" -D INPUT -j SENTINEL-INPUT 2>/dev/null; do :; done
        while sudo "$bin" -D FORWARD -j SENTINEL-ISOLATE 2>/dev/null; do :; done
        for ch in SENTINEL-DOCKER-USER SENTINEL-INPUT SENTINEL-ISOLATE; do
            sudo "$bin" -F "$ch" 2>/dev/null || true
            sudo "$bin" -X "$ch" 2>/dev/null || true
        done
    done
    echo "⚠️ Python infrastructure module unavailable; Sentinel chains detached and ip6tables FORWARD left untouched."
fi

# 5. Save SDN Readiness State atomically (R09-10 / R10-M8 / PG-08: absolute $REPO_ROOT/runtime, cleanup trap, fsync, non-root owner)
RUNTIME_DIR="$REPO_ROOT/runtime"
STATE_TARGET="$RUNTIME_DIR/sdn_state.json"
REPO_OWNER="$(stat -c '%U' "$REPO_ROOT" 2>/dev/null || echo "")"
if [ -n "${SENTINEL_APP_USER:-}" ]; then
    TARGET_USER="$SENTINEL_APP_USER"
elif [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    TARGET_USER="$SUDO_USER"
elif [ -n "$REPO_OWNER" ] && [ "$REPO_OWNER" != "root" ]; then
    TARGET_USER="$REPO_OWNER"
else
    TARGET_USER="mahanth-s"
fi
RUNTIME_DIR_CREATED=0
if [ -L "$RUNTIME_DIR" ]; then
    echo "❌ Refusing to write into symlinked runtime directory: $RUNTIME_DIR" >&2
    exit 1
fi
if [ ! -d "$RUNTIME_DIR" ]; then
    mkdir -p "$RUNTIME_DIR"
    RUNTIME_DIR_CREATED=1
fi
if [ "$(id -u)" -eq 0 ] && id "$TARGET_USER" >/dev/null 2>&1; then
    TARGET_GROUP="${SENTINEL_APP_GROUP:-$(id -gn "$TARGET_USER" 2>/dev/null || echo "$TARGET_USER")}"
    if [ "$RUNTIME_DIR_CREATED" -eq 1 ] && getent group "$TARGET_GROUP" >/dev/null 2>&1; then
        chown -h "$TARGET_USER:$TARGET_GROUP" "$RUNTIME_DIR" || echo "⚠️ Failed to chown $RUNTIME_DIR to $TARGET_USER:$TARGET_GROUP" >&2
    fi
fi
STATE_TMP="$(mktemp "$RUNTIME_DIR/.sdn_state.json.XXXXXX")" || {
    echo "❌ Failed to create temporary state file in $RUNTIME_DIR" >&2
    exit 1
}
cleanup_state_tmp() {
    if [ -n "${STATE_TMP:-}" ] && [ -e "$STATE_TMP" ]; then
        rm -f "$STATE_TMP"
    fi
}
trap cleanup_state_tmp EXIT
cat <<EOF > "$STATE_TMP"
{
  "onos": false,
  "ovs": false,
  "nat": false,
  "controller_connected": false,
  "internet": false,
  "api_healthy": false,
  "bridge_port_attached": false,
  "stale_ports_detected": 0,
  "capture_interface": "",
  "ovs_bridge_up": false,
  "link_carrier": false,
  "forwarding_active": false,
  "interface_flapping": false,
  "last_successful_attach": "",
  "overall_status": "NOT_READY",
  "last_check": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
if command -v sync >/dev/null 2>&1; then
    sync -d "$STATE_TMP" 2>/dev/null || sync 2>/dev/null || true
fi
if [ ! -f "$STATE_TMP" ] || [ -L "$STATE_TMP" ]; then
    echo "❌ Temporary state file is not a regular file: $STATE_TMP" >&2
    exit 1
fi
chmod 0644 "$STATE_TMP"
if [ "$(id -u)" -eq 0 ] && id "$TARGET_USER" >/dev/null 2>&1; then
    TARGET_GROUP="${SENTINEL_APP_GROUP:-$(id -gn "$TARGET_USER" 2>/dev/null || echo "$TARGET_USER")}"
    if getent group "$TARGET_GROUP" >/dev/null 2>&1; then
        chown -h "$TARGET_USER:$TARGET_GROUP" "$STATE_TMP" || echo "⚠️ Failed to chown $STATE_TMP to $TARGET_USER:$TARGET_GROUP" >&2
    else
        echo "⚠️ Target group '$TARGET_GROUP' not found; leaving $STATE_TMP ownership unchanged" >&2
    fi
fi
mv -f "$STATE_TMP" "$STATE_TARGET"
STATE_TMP=""
if command -v sync >/dev/null 2>&1; then
    sync -d "$RUNTIME_DIR" 2>/dev/null || true
fi

if [ "$FW_UNLOAD_RC" -ne 0 ]; then
    echo "❌ SDN Infrastructure stopped with firewall/state error (exit $FW_UNLOAD_RC)."
    exit "$FW_UNLOAD_RC"
fi
if [ "$DNSMASQ_STOP_RC" -ne 0 ]; then
    echo "❌ SDN Infrastructure stopped with dnsmasq teardown error (exit $DNSMASQ_STOP_RC)."
    exit "$DNSMASQ_STOP_RC"
fi
echo "✅ SDN Infrastructure stopped (ONOS container remains running)."
echo "=== Shutdown Completed ==="

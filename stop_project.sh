#!/bin/bash
# SDN Sentinel — Application Stack Shutdown Script
# Terminates running instances of Backend API, Traffic Agent, and Dashboard.

echo "=== Stopping SDN Sentinel Application Stack ==="

kill_process() {
    local pattern=$1
    local name=$2
    echo "⚙️  Stopping $name..."
    sudo pkill -f "$pattern" 2>/dev/null || true
}

stop_orchestrator() {
    echo "⚙️  Stopping System Orchestrator..."
    local caller_pid="${SENTINEL_ROLLBACK_CALLER_PID:-}"
    local pids
    pids=$(pgrep -f "[b]rain\.bootstrap\.orchestrator" 2>/dev/null || true)
    local targets=""
    local pid
    for pid in $pids; do
        if [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ]; then
            continue
        fi
        if [ -n "$caller_pid" ] && [ "$pid" = "$caller_pid" ]; then
            continue
        fi
        targets="$targets $pid"
    done
    if [ -n "$targets" ]; then
        sudo kill $targets 2>/dev/null || true
    fi
}

kill_port() {
    local port=$1
    local name=$2
    local pids=$(sudo ss -tlnp | grep -E ":$port[[:space:]]" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true)
    if [ -n "$pids" ]; then
        echo "⚙️  Stopping process on port $port ($name, PIDs: $pids)..."
        sudo kill $pids 2>/dev/null || true
        sleep 1
        local check_pids=$(sudo ss -tlnp | grep -E ":$port[[:space:]]" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true)
        if [ -n "$check_pids" ]; then
            echo "⚠️  Force-killing unresponsive process on port $port (PIDs: $check_pids)..."
            sudo kill -9 $check_pids 2>/dev/null || true
        fi
    else
        echo "⚙️  Port $port ($name) is not in use."
    fi
}

# 1. Stop Dashboard
kill_process "vite" "React Dashboard (Vite)"
kill_process "node.*dev" "React Dashboard (Node)"
kill_port 5173 "React Dashboard"

# 2. Stop Traffic Agent
kill_process "traffic_agent.py" "Traffic Agent"

# 2.5 Stop Telemetry Agent (Python ML Pipeline)
kill_process "telemetry_agent.py" "Telemetry Agent"

# 3. Stop Telemetry Service (ONOS Telemetry Collector)
kill_process "telemetry-service.*.jar" "Java Telemetry Service"

# 4. Stop Backend API
kill_process "api_server.py" "Backend API"
kill_port 5000 "Backend API"

# 4.5 Stop Orchestrator (exclude active rollback caller while preserving standalone stop)
stop_orchestrator

# 5. Clean up NAT, Forwarding, Isolation rules & restore trustworthy IPv6 baseline
echo "⚙️  Cleaning up NAT, forwarding, and isolation rules..."
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN=""
if [ -x "$REPO_ROOT/.venv/bin/python3" ]; then
    PYTHON_BIN="$REPO_ROOT/.venv/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
fi

WAN_IF=$("$PYTHON_BIN" -c 'import json; print(json.load(open("'"$REPO_ROOT"'/config.json")).get("wan_interface", "ens33"))' 2>/dev/null || ip route | awk '/default/ {print $5; exit}')
WAN_IF="${WAN_IF:-ens33}"

FW_UNLOAD_RC=0
if [ -n "$PYTHON_BIN" ] && [ -f "$REPO_ROOT/brain/bootstrap/infrastructure.py" ]; then
    sudo "$PYTHON_BIN" "$REPO_ROOT/brain/bootstrap/infrastructure.py" --unload-firewall || FW_UNLOAD_RC=$?
else
    sudo iptables -t nat -D POSTROUTING -s 10.10.10.0/24 -o "$WAN_IF" -j MASQUERADE 2>/dev/null || true
    sudo iptables -D FORWARD -i ovs-router -o "$WAN_IF" -j ACCEPT 2>/dev/null || true
    sudo iptables -D FORWARD -i "$WAN_IF" -o ovs-router -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    sudo iptables -D FORWARD -i "$WAN_IF" -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    for bin in iptables ip6tables; do
        sudo "$bin" -D DOCKER-USER -j SENTINEL-DOCKER-USER 2>/dev/null || true
        sudo "$bin" -D INPUT -j SENTINEL-INPUT 2>/dev/null || true
        sudo "$bin" -D FORWARD -j SENTINEL-ISOLATE 2>/dev/null || true
        for ch in SENTINEL-DOCKER-USER SENTINEL-INPUT SENTINEL-ISOLATE; do
            sudo "$bin" -F "$ch" 2>/dev/null || true
            sudo "$bin" -X "$ch" 2>/dev/null || true
        done
    done
    echo "⚠️ Python infrastructure module unavailable; Sentinel chains detached and ip6tables FORWARD left untouched."
fi

# 6. Stop SDN Infrastructure & Mininet
if [ -f "$REPO_ROOT/scripts/stop_sdn.sh" ]; then
    sudo "$REPO_ROOT/scripts/stop_sdn.sh" || FW_UNLOAD_RC=$?
fi
echo "⚙️  Cleaning up Mininet..."
sudo mn -c 2>/dev/null || true

sleep 1
if [ "$FW_UNLOAD_RC" -ne 0 ]; then
    echo "❌ SDN Sentinel stopped with firewall/state warning or error (exit $FW_UNLOAD_RC)."
    exit "$FW_UNLOAD_RC"
fi
echo "✅ SDN Sentinel Application Stack has been stopped."
echo "=== Shutdown Completed ==="


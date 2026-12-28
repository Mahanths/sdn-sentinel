#!/bin/bash
# SDN Sentinel — Topology Health-Check Script
# Performs health checks on infrastructure layer and dynamic bridge port recovery.

READY=true

echo "=== SDN Sentinel Topology Verification ==="

# 1. Check ONOS Docker Container
ONOS_RUNNING=$(docker inspect -f '{{.State.Running}}' onos 2>/dev/null || echo "false")
if [ "$ONOS_RUNNING" = "true" ]; then
    echo " [PASS] ONOS"
else
    echo " [FAIL] ONOS (Container not running)"
    READY=false
fi

# 2. Check OVS Bridge s1
OVS_EXISTS=false
OVS_BRIDGE_UP=false
if sudo ovs-vsctl br-exists s1 2>/dev/null; then
    OVS_EXISTS=true
    # Verify s1 bridge interface is UP in Linux kernel
    if ip link show s1 2>/dev/null | grep -q "state DOWN"; then
        echo " [FAIL] OVS (Bridge s1 exists but link state is DOWN)"
        READY=false
    else
        echo " [PASS] OVS (Bridge s1 exists and is UP)"
        OVS_BRIDGE_UP=true
    fi
else
    echo " [FAIL] OVS (Bridge s1 does not exist)"
    READY=false
fi

# 3. Check Controller Connection
CONTROLLER_CONNECTED=false
if sudo ovs-vsctl show | grep -A1 "Controller" | grep -q "is_connected: true"; then
    echo " [PASS] Controller"
    CONTROLLER_CONNECTED=true
else
    echo " [FAIL] Controller (OVS not connected to ONOS)"
    READY=false
fi

# 4. Check Gateway (veth pair and IP address)
VETH_ROUTER_UP=$(ip link show ovs-router 2>/dev/null | grep -q "state UP" && echo "true" || echo "false")
VETH_WAN_UP=$(ip link show ovs-wan 2>/dev/null | grep -q "state UP" && echo "true" || echo "false")
GW_IP_OK=$(ip addr show ovs-router 2>/dev/null | grep -q "10.10.10.1" && echo "true" || echo "false")

if [ "$VETH_ROUTER_UP" = "true" ] && [ "$VETH_WAN_UP" = "true" ] && [ "$GW_IP_OK" = "true" ]; then
    echo " [PASS] Gateway"
else
    echo " [FAIL] Gateway (veth interfaces or IP 10.10.10.1 missing/down)"
    READY=false
fi

# 5. Check NAT and Forwarding Rules
IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward)
WAN_IF=$(ip route | awk '/default/ {print $5}' | head -n1)
NAT_OK=false
FORWARD_OK=false

if [ -n "$WAN_IF" ]; then
    if sudo iptables -t nat -C POSTROUTING -o "$WAN_IF" -j MASQUERADE 2>/dev/null; then
        NAT_OK=true
    fi
    if sudo iptables -C FORWARD -i ovs-router -o "$WAN_IF" -j ACCEPT 2>/dev/null && \
       sudo iptables -C FORWARD -i "$WAN_IF" -o ovs-router -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
        FORWARD_OK=true
    fi
fi

if [ "$IP_FORWARD" = "1" ] && [ "$NAT_OK" = "true" ] && [ "$FORWARD_OK" = "true" ]; then
    echo " [PASS] NAT"
else
    echo " [FAIL] NAT (IP forwarding, iptables NAT, or FORWARD rules missing)"
    READY=false
fi

# 6. Check Host Discovery in ONOS (Warning only, does not block readiness)
HOSTS_FOUND=false
if [ "$ONOS_RUNNING" = "true" ]; then
    HOSTS_JSON=$(curl -s -u onos:rocks http://localhost:8181/onos/v1/hosts)
    if [ -n "$HOSTS_JSON" ]; then
        for mac in "ea:56:04:c1:31:3b" "6e:8c:20:2a:6f:11" "50:d4:f7:72:be:cd" "bc:c7:da:20:25:48"; do
            if echo "$HOSTS_JSON" | grep -q -i "$mac"; then
                HOSTS_FOUND=true
                break
            fi
        done
    fi
fi

if [ "$HOSTS_FOUND" = "true" ]; then
    echo " [PASS] Host Discovery"
else
    echo " [WARN] Host Discovery (No physical hosts discovered by ONOS yet)"
fi

# 7. Check Internet Connectivity
INTERNET_OK=false
if ping -c 1 -W 2 8.8.8.8 >/dev/null 2>&1; then
    echo " [PASS] Internet"
    INTERNET_OK=true
else
    echo " [FAIL] Internet (Ping to 8.8.8.8 failed)"
    READY=false
fi

# 8. Check API Server Health (Optional/Offline if not started)
API_RUNNING=false
if pgrep -f "api_server.py" >/dev/null 2>&1; then
    API_RUNNING=true
fi

API_STATUS="000"
if [ "$API_RUNNING" = "true" ]; then
    API_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -m 2 http://localhost:5000/health || echo "000")
    if [ "$API_STATUS" = "200" ]; then
        echo " [PASS] API Server"
    else
        echo " [FAIL] API Server (Running but status code: $API_STATUS)"
        READY=false
    fi
else
    echo " [INFO] API Server (Offline - not started yet)"
fi

# 9. Dynamic Interface Resolution, Flapping Protection & Safety Audits
CONFIG_PATH="/home/mahanth-s/sdnproject/config.json"
CAPTURE_INTERFACE=$(python3 -c "import json; print(json.load(open('$CONFIG_PATH')).get('capture_interface', 'enx00e04c3a1890'))" 2>/dev/null || echo "enx00e04c3a1890")

# Interface Flapping Protection Check
FLAPPING=false
FLAP_CHECK=$(python3 -c "
import json, os, datetime
flap_file = 'runtime/interface_flap_state.json'
now = datetime.datetime.utcnow().timestamp()
state = {'disconnect_count': 0, 'last_disconnect': 0.0, 'history': []}
if os.path.exists(flap_file):
    try:
        with open(flap_file, 'r') as f: state = json.load(f)
    except Exception: pass
state['history'] = [t for t in state.get('history', []) if now - t < 300]
is_flap = len(state['history']) >= 3
print(f'flapping={is_flap};count={len(state[\"history\"])}')
" 2>/dev/null || echo "flapping=false;count=0")

eval "$FLAP_CHECK"
if [ "$flapping" = "true" ]; then
    echo " ❌ [INTERFACE-FLAPPING] Interface disconnect_count=$count >= 3 within 5 minutes! Auto-recovery suspended."
    FLAPPING=true
    READY=false
fi

# Check expected interface presence and trigger rediscovery if missing
INTERFACE_EXISTS=false
if [ -n "$CAPTURE_INTERFACE" ] && ip link show "$CAPTURE_INTERFACE" >/dev/null 2>&1; then
    INTERFACE_EXISTS=true
else
    # Try last known good from bridge_state.json
    LAST_GOOD=$(python3 -c "import json, os; print(json.load(open('runtime/bridge_state.json')).get('last_known_interface', '')) if os.path.exists('runtime/bridge_state.json') else print('')" 2>/dev/null)
    if [ -n "$LAST_GOOD" ] && ip link show "$LAST_GOOD" >/dev/null 2>&1; then
        echo " 🔧 [AUTO-RECOVERY] Configured interface $CAPTURE_INTERFACE is missing. Using persisted Last Known Good interface: $LAST_GOOD"
        CAPTURE_INTERFACE=$LAST_GOOD
        INTERFACE_EXISTS=true
    else
        # Dynamic candidate discovery matching enx* or usb*
        CANDIDATES=$(ip -br link | awk '$1 ~ /^(enx|usb)/ {print $1}')
        CANDIDATE_COUNT=$(echo "$CANDIDATES" | grep -v '^$' | wc -l || echo 0)
        if [ "$CANDIDATE_COUNT" -gt 1 ]; then
            echo " ❌ [INTERFACE-AMBIGUOUS] Multiple candidates found: $(echo $CANDIDATES | tr '\n' ' '). Manual selection required."
            READY=false
        elif [ "$CANDIDATE_COUNT" -eq 1 ]; then
            CANDIDATE=$(echo "$CANDIDATES" | tr -d '\n' | tr -d ' ')
            echo " 📢 [INTERFACE-REDISCOVERED] Resolved single suitable candidate: $CANDIDATE"
            CAPTURE_INTERFACE=$CANDIDATE
            INTERFACE_EXISTS=true
        else
            echo " ❌ [INTERFACE-MISSING] Capture interface missing and no usb/enx candidates found."
            READY=false
        fi
    fi
fi

BRIDGE_PORT_ATTACHED=false
LINK_CARRIER=false
FORWARDING_ACTIVE=false
RECONCILIATION_FAILED=false
STALE_PORTS_DETECTED=0

if [ "$INTERFACE_EXISTS" = "true" ]; then
    # Verify Link Carrier State
    if [ -f "/sys/class/net/$CAPTURE_INTERFACE/carrier" ]; then
        CARRIER=$(cat "/sys/class/net/$CAPTURE_INTERFACE/carrier" 2>/dev/null || echo 0)
    else
        CARRIER=0
    fi
    if [ "$CARRIER" = "1" ]; then
        LINK_CARRIER=true
    else
        echo " ❌ [LINK-DOWN] Physical link carrier is DOWN (0) on $CAPTURE_INTERFACE."
        READY=false
    fi

    # Verify if interface is attached to bridge s1
    ATTACHED=false
    if sudo ovs-vsctl list-ports s1 2>/dev/null | grep -q "^${CAPTURE_INTERFACE}$"; then
        # Check for OVS error on the interface
        PORT_ERROR=$(sudo ovs-vsctl get interface "$CAPTURE_INTERFACE" error 2>/dev/null || echo "[]")
        if [ "$PORT_ERROR" != "[]" ] && [ -n "$PORT_ERROR" ]; then
            echo " ❌ [FAIL] Interface $CAPTURE_INTERFACE in OVS has error: $PORT_ERROR"
            STALE_PORTS_DETECTED=$((STALE_PORTS_DETECTED + 1))
            READY=false
        else
            ATTACHED=true
        fi
    fi

    # Auto-reattachment logic
    WAN_IFACE=$(ip route show default | grep -Po '(?<=dev )[^ ]+' | head -n1)
    if [ "$CAPTURE_INTERFACE" = "$WAN_IFACE" ]; then
        echo " ⚠️ [FATAL ARCHITECTURE PREVENTION] Interface $CAPTURE_INTERFACE is the active host WAN interface. Refusing to attach to OVS."
        ATTACHED=true  # Pretend it is attached to avoid loop
    elif [ "$ATTACHED" = "false" ] && [ "$FLAPPING" != "true" ]; then
        echo " 🔧 [AUTO-RECOVERY] Interface $CAPTURE_INTERFACE exists but is detached. Automatically reattaching to s1..."
        sudo ovs-vsctl del-port s1 "$CAPTURE_INTERFACE" 2>/dev/null || true
        sudo ip link set "$CAPTURE_INTERFACE" up
        if sudo ovs-vsctl add-port s1 "$CAPTURE_INTERFACE" 2>/dev/null; then
            echo " ✅ [AUTO-RECOVERY] Successfully attached $CAPTURE_INTERFACE to s1."
            ATTACHED=true
            
            # Setup warmup period (20s) and persist last known good
            python3 -c "
import json, datetime
path = 'runtime/bridge_state.json'
data = {
    'last_known_interface': '$CAPTURE_INTERFACE',
    'last_successful_attach': datetime.datetime.utcnow().isoformat() + 'Z',
    'warmup_until': (datetime.datetime.utcnow() + datetime.timedelta(seconds=20)).isoformat() + 'Z'
}
with open(path, 'w') as f: json.dump(data, f, indent=2)
" 2>/dev/null

            # Record reattachment to clear flap status or register event
            echo " 🔌 [ONOS-RECONCILE] Triggering ONOS device/host refresh..."
            curl -s -u onos:rocks -X POST http://localhost:8181/onos/v1/applications/org.onosproject.fwd/active >/dev/null || true
            
            # Host discovery validation timeout (15s)
            RECONCILED=false
            for s in {1..15}; do
                HOSTS_JSON=$(curl -s -u onos:rocks http://localhost:8181/onos/v1/hosts || echo "")
                for mac in "ea:56:04:c1:31:3b" "6e:8c:20:2a:6f:11" "50:d4:f7:72:be:cd" "bc:c7:da:20:25:48"; do
                    if echo "$HOSTS_JSON" | grep -q -i "$mac"; then
                        RECONCILED=true
                        break 2
                    fi
                done
                sleep 1
            done
            if [ "$RECONCILED" = "true" ]; then
                echo " ✅ [ONOS-RECONCILE] Host discovery verified."
            else
                echo " ❌ [ONOS-RECONCILE] Host reconciliation timed out!"
                RECONCILIATION_FAILED=true
                READY=false
            fi
        else
            echo " ❌ [FAIL] Auto-reattachment of $CAPTURE_INTERFACE failed."
            READY=false
            
            # Record disconnect event for flapping
            python3 -c "
import json, os, datetime
flap_file = 'runtime/interface_flap_state.json'
now = datetime.datetime.utcnow().timestamp()
state = {'disconnect_count': 0, 'last_disconnect': 0.0, 'history': []}
if os.path.exists(flap_file):
    try:
        with open(flap_file, 'r') as f: state = json.load(f)
    except Exception: pass
state['history'] = [t for t in state.get('history', []) if now - t < 300]
state['history'].append(now)
state['disconnect_count'] = len(state['history'])
state['last_disconnect'] = datetime.datetime.utcnow().isoformat() + 'Z'
with open(flap_file, 'w') as f: json.dump(state, f, indent=2)
" 2>/dev/null
        fi
    fi

    if [ "$ATTACHED" = "true" ]; then
        BRIDGE_PORT_ATTACHED=true
        
        # Verify packet forwarding counters
        IN_WARMUP=false
        WARMUP_UNTIL=$(python3 -c "import json, os, datetime; print(json.load(open('runtime/bridge_state.json')).get('warmup_until', '')) if os.path.exists('runtime/bridge_state.json') else print('')" 2>/dev/null)
        if [ -n "$WARMUP_UNTIL" ]; then
            NOW_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
            if [[ "$NOW_ISO" < "$WARMUP_UNTIL" ]]; then
                IN_WARMUP=true
            fi
        fi

        if [ "$IN_WARMUP" = "true" ]; then
            echo " 🕒 [FORWARDING-WARMUP] Skipping packet counter checks (Warmup active)."
            FORWARDING_ACTIVE=true
        else
            # Resolve ofport number for the capture interface
            OFPORT=$(sudo ovs-vsctl get Interface "${CAPTURE_INTERFACE}" ofport 2>/dev/null | tr -d '"' | tr -d ' ' || echo "")
            if [[ "$OFPORT" =~ ^[0-9]+$ ]]; then
                PORT_PATTERN="in_port=${OFPORT}(,|[[:space:]]|$)|output:${OFPORT}(,|[[:space:]]|$)"
            else
                PORT_PATTERN="in_port=.*${CAPTURE_INTERFACE}|output:.*${CAPTURE_INTERFACE}"
            fi

            FLOWS=$(sudo ovs-ofctl dump-flows s1 -O OpenFlow13 2>/dev/null || echo "")
            MATCH_FLOWS=$(echo "$FLOWS" | grep -E "$PORT_PATTERN" || echo "")
            NORMAL_FLOWS=$(echo "$FLOWS" | grep -i "actions=NORMAL" || echo "")
            
            ANY_PACKETS=false
            if [ -n "$MATCH_FLOWS" ]; then
                PACKET_COUNTS=$(echo "$MATCH_FLOWS" | grep -o "n_packets=[0-9]*" | cut -d= -f2)
                for count in $PACKET_COUNTS; do
                    if [ "$count" -gt 0 ]; then
                        ANY_PACKETS=true
                        break
                    fi
                done
            fi

            ANY_NORMAL_PACKETS=false
            if [ -n "$NORMAL_FLOWS" ]; then
                NORMAL_COUNTS=$(echo "$NORMAL_FLOWS" | grep -o "n_packets=[0-9]*" | cut -d= -f2)
                for count in $NORMAL_COUNTS; do
                    if [ "$count" -gt 0 ]; then
                        ANY_NORMAL_PACKETS=true
                        break
                    fi
                done
            fi

            # Print flow check trace
            echo " [FLOW-CHECK] in_port/output flows matched: $([ -n "$MATCH_FLOWS" ] && echo "YES" || echo "NO"), packets_found=$ANY_PACKETS"
            echo " [FLOW-CHECK] actions=NORMAL flows matched: $([ -n "$NORMAL_FLOWS" ] && echo "YES" || echo "NO"), normal_packets_found=$ANY_NORMAL_PACKETS"

            if [ "$ANY_PACKETS" = "true" ] || [ "$ANY_NORMAL_PACKETS" = "true" ]; then
                FORWARDING_ACTIVE=true
            else
                echo " [FLOW-CHECK] n_packets check failed. Running port statistics fallback..."
                RX_1=$(sudo ovs-ofctl dump-ports s1 "$CAPTURE_INTERFACE" -O OpenFlow13 2>/dev/null | grep -o -E "rx pkts=[0-9]+" | cut -d= -f2 || echo 0)
                sleep 1
                RX_2=$(sudo ovs-ofctl dump-ports s1 "$CAPTURE_INTERFACE" -O OpenFlow13 2>/dev/null | grep -o -E "rx pkts=[0-9]+" | cut -d= -f2 || echo 0)
                echo " [FLOW-CHECK] $CAPTURE_INTERFACE rx packets: t1=$RX_1, t2=$RX_2"
                if [ "$RX_2" -gt "$RX_1" ]; then
                    echo " [FLOW-CHECK] Port rx counters are increasing. Forwarding is ACTIVE."
                    FORWARDING_ACTIVE=true
                else
                    echo " ⚠️  [FORWARDING-INACTIVE] Packet counters are zero and port stats are static on $CAPTURE_INTERFACE."
                    FORWARDING_ACTIVE=false
                fi
            fi
        fi
    fi
fi

# Scan for any OTHER stale ports on s1 (excluding ovs-wan and current capture interface)
for port in $(sudo ovs-vsctl list-ports s1 2>/dev/null); do
    if [ "$port" != "ovs-wan" ] && [ "$port" != "$CAPTURE_INTERFACE" ]; then
        STALE=false
        if ! ip link show "$port" >/dev/null 2>&1; then
            STALE=true
        else
            PORT_ERROR=$(sudo ovs-vsctl get interface "$port" error 2>/dev/null || echo "[]")
            if [ "$PORT_ERROR" != "[]" ] && [ -n "$PORT_ERROR" ]; then
                STALE=true
            fi
        fi
        if [ "$STALE" = "true" ]; then
            echo " ❌ [FAIL] Stale port found on s1: $port"
            STALE_PORTS_DETECTED=$((STALE_PORTS_DETECTED + 1))
            READY=false
        fi
    fi
done

# If forwarding is inactive (warning only, do not fail readiness per instructions)
# If bridge_port_attached is false, link_carrier is false, or OVS s1 is down, fail readiness.
if [ "$BRIDGE_PORT_ATTACHED" != "true" ] || [ "$LINK_CARRIER" != "true" ] || [ "$OVS_BRIDGE_UP" != "true" ] || [ "$STALE_PORTS_DETECTED" -gt 0 ] || [ "$FLAPPING" = "true" ] || [ "$RECONCILIATION_FAILED" = "true" ]; then
    READY=false
fi

echo "----------------------------------------"

# 10. Update state in runtime/sdn_state.json based on health checks
mkdir -p runtime
cat <<EOF > runtime/sdn_state.json
{
  "onos": $([ "$ONOS_RUNNING" = "true" ] && echo "true" || echo "false"),
  "ovs": $([ "$OVS_EXISTS" = "true" ] && echo "true" || echo "false"),
  "nat": $([ "$NAT_OK" = "true" ] && echo "true" || echo "false"),
  "controller_connected": $([ "$CONTROLLER_CONNECTED" = "true" ] && echo "true" || echo "false"),
  "internet": $([ "$INTERNET_OK" = "true" ] && echo "true" || echo "false"),
  "api_healthy": $([ "$API_RUNNING" = "true" ] && [ "$API_STATUS" = "200" ] && echo "true" || echo "false"),
  "bridge_port_attached": $([ "$BRIDGE_PORT_ATTACHED" = "true" ] && echo "true" || echo "false"),
  "stale_ports_detected": $STALE_PORTS_DETECTED,
  "capture_interface": "$CAPTURE_INTERFACE",
  "ovs_bridge_up": $([ "$OVS_BRIDGE_UP" = "true" ] && echo "true" || echo "false"),
  "link_carrier": $([ "$LINK_CARRIER" = "true" ] && echo "true" || echo "false"),
  "forwarding_active": $([ "$FORWARDING_ACTIVE" = "true" ] && echo "true" || echo "false"),
  "interface_flapping": $([ "$FLAPPING" = "true" ] && echo "true" || echo "false"),
  "last_successful_attach": "$(python3 -c "import json, os; print(json.load(open('runtime/bridge_state.json')).get('last_successful_attach', '')) if os.path.exists('runtime/bridge_state.json') else print('')" 2>/dev/null)",
  "overall_status": $([ "$READY" = "true" ] && echo '"READY"' || echo '"NOT_READY"'),
  "last_check": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
sudo chown -R mahanth-s:mahanth-s runtime 2>/dev/null || true

# 11. Print overall readiness
if [ "$READY" = "true" ]; then
    echo "Overall Status: READY"
    exit 0
else
    echo "Overall Status: NOT_READY"
    exit 1
fi

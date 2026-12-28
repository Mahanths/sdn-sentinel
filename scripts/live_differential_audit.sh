#!/bin/bash
# SDN Sentinel - Live Differential Audit Script
# Captures critical system state every 1 second to identify exact divergence moments.

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo ./scripts/live_differential_audit.sh)"
  exit 1
fi

# Create audit directory
SESSION_DIR="evidence/live_audit_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$SESSION_DIR"
echo "[*] Starting live continuous audit..."
echo "[*] Capturing to $SESSION_DIR"
echo "[*] Press Ctrl+C IMMEDIATELY after the phone loses Internet access."
echo "--------------------------------------------------------"

COUNT=0
while true; do
    TIMESTAMP=$(date +%H%M%S)
    SNAP_DIR="$SESSION_DIR/snap_$TIMESTAMP"
    mkdir -p "$SNAP_DIR"

    # 1. OVS Flows
    ovs-ofctl dump-flows s1 -O OpenFlow13 > "$SNAP_DIR/ovs_flows.txt" 2>/dev/null

    # 2. OVS Meters
    ovs-ofctl dump-meters s1 -O OpenFlow13 > "$SNAP_DIR/ovs_meters.txt" 2>/dev/null

    # 3. iptables
    iptables-save > "$SNAP_DIR/iptables.txt" 2>/dev/null

    # 4. SQLite hosts table
    sqlite3 sdnsentinel.db "SELECT mac, primary_ip, status, trust_score, enforcement_state FROM hosts;" > "$SNAP_DIR/db_hosts.txt" 2>/dev/null

    # 5. ONOS Flows (via REST)
    curl -u onos:rocks -s http://localhost:8181/onos/v1/flows > "$SNAP_DIR/onos_flows.json" 2>/dev/null

    # 6. Tail Logs
    tail -n 50 logs/backend.log > "$SNAP_DIR/backend_tail.log" 2>/dev/null
    tail -n 50 /tmp/sdn_agent_stats.json > "$SNAP_DIR/traffic_agent_stats.json" 2>/dev/null
    tail -n 50 enforcement_journal.json > "$SNAP_DIR/journal_tail.json" 2>/dev/null

    ((COUNT++))
    echo -ne "\r[+] Captured snapshot #$COUNT at $TIMESTAMP (waiting 1s)..."
    sleep 1
done

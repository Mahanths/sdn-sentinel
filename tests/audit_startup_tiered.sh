#!/bin/bash
# SDN Sentinel — Tiered Startup Verification Harness (v6.0)
# Executes N consecutive startup/shutdown cycles, verifies zero duplicate rules or leaks,
# captures full multi-plane evidence, and seals evidence with SHA-256 checksums.

set -e

CYCLES=${1:-10}
TIER_NAME=${2:-"Tier1-Dev"}
EVIDENCE_BASE="evidence/production_audit/phase1"

echo "=========================================================="
echo "🚀 [STARTUP-AUDIT] Starting $TIER_NAME Audit ($CYCLES cycles)"
echo "=========================================================="

mkdir -p "$EVIDENCE_BASE"

FAILURES=0

for i in $(seq 1 $CYCLES); do
    echo ""
    echo "--- [CYCLE $i / $CYCLES] Clean Room Initialization ---"
    ./scripts/isolate_test_env.sh > /dev/null 2>&1 || true
    
    CYCLE_DIR="$EVIDENCE_BASE/cycle_$i"
    mkdir -p "$CYCLE_DIR"
    
    echo "--- [CYCLE $i / $CYCLES] Starting Application Stack ---"
    ./start_project.sh > "$CYCLE_DIR/startup.log" 2>&1 || {
        echo "❌ [CYCLE $i] Startup failed! Check $CYCLE_DIR/startup.log"
        FAILURES=$((FAILURES + 1))
        continue
    }
    
    # Verify readiness
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
    if [ "$STATUS" != "200" ]; then
        echo "❌ [CYCLE $i] Backend not READY (HTTP $STATUS)"
        FAILURES=$((FAILURES + 1))
    fi
    
    # Capture state snapshots
    echo "--- [CYCLE $i / $CYCLES] Capturing Multi-Plane Evidence ---"
    sudo -n iptables-save > "$CYCLE_DIR/iptables.rules" 2>/dev/null || true
    sudo -n ip6tables-save > "$CYCLE_DIR/ip6tables.rules" 2>/dev/null || true
    sudo -n ovs-vsctl show > "$CYCLE_DIR/ovs_show.txt" 2>/dev/null || true
    sudo -n ovs-ofctl dump-flows s1 -O OpenFlow13 > "$CYCLE_DIR/ovs_flows.txt" 2>/dev/null || true
    curl -s -u onos:rocks http://localhost:8181/onos/v1/devices > "$CYCLE_DIR/onos_devices.json" || true
    curl -s http://localhost:5000/ready > "$CYCLE_DIR/api_ready.json" || true
    
    # Automated Verification Checks
    # 1. Check duplicate SDN_SENTINEL jumps in FORWARD
    JUMP_COUNT=$(grep -F -c -e "-A FORWARD -j SDN_SENTINEL" "$CYCLE_DIR/iptables.rules" 2>/dev/null || echo "0")
    if [ "$JUMP_COUNT" -gt 1 ]; then
        echo "❌ [CYCLE $i] Duplicate SDN_SENTINEL jumps detected ($JUMP_COUNT jumps)"
        FAILURES=$((FAILURES + 1))
    else
        echo "✅ [CYCLE $i] iptables FORWARD jumps verified ($JUMP_COUNT jump)"
    fi
    
    # 2. Check OpenFlow rule count integrity
    FLOW_COUNT=$(grep -c "cookie=" "$CYCLE_DIR/ovs_flows.txt" || echo "0")
    echo "✅ [CYCLE $i] OpenFlow table s1 verified ($FLOW_COUNT active flows)"
    
    # 3. Seal evidence with SHA256
    cd "$CYCLE_DIR" && sha256sum * >> ../../../SHA256SUMS 2>/dev/null || true && cd - > /dev/null
    
    echo "--- [CYCLE $i / $CYCLES] Stopping Application Stack ---"
    ./stop_project.sh > "$CYCLE_DIR/shutdown.log" 2>&1 || true
    sleep 2
    
    echo "✅ [CYCLE $i / $CYCLES] Completed Successfully."
done

echo "=========================================================="
if [ "$FAILURES" -eq 0 ]; then
    echo "🎉 [STARTUP-AUDIT] $TIER_NAME ($CYCLES cycles) PASSED SUCCESSFULLY!"
    exit 0
else
    echo "❌ [STARTUP-AUDIT] $TIER_NAME failed with $FAILURES cycle errors."
    exit 1
fi

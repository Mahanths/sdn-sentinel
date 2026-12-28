#!/bin/bash
# =============================================================================
# SDN Sentinel — One-Shot Data Plane Forwarding Baseline Repair
# Installs a priority=100 NORMAL forwarding flow on OVS bridge s1.
#
# WHY THIS IS NEEDED:
#   fail-mode=secure drops all packets with no matching flow.
#   ONOS fwd installs flows reactively, but requires a first packet-in that
#   may never arrive in some topologies. This rule is a catch-all fallback
#   at priority=100, far below all Sentinel enforcement rules (22000-50000).
#
# SAFETY:
#   - Enforcement rules (block/isolate/rate-limit) at priority 22000-50000
#     always override this rule. Blocked hosts REMAIN blocked.
#   - Idempotent: safe to run repeatedly.
#   - Does NOT disable fail-mode=secure.
#   - Does NOT require restarting ONOS or the API server.
#
# USAGE:
#   sudo ./scripts/repair_forwarding_baseline.sh
# =============================================================================

set -euo pipefail

BRIDGE="s1"
PRIORITY=100
FLOW_SPEC="table=0,priority=${PRIORITY},actions=NORMAL"

echo "============================================================"
echo "  SDN Sentinel — Forwarding Baseline Repair"
echo "  Bridge: ${BRIDGE}  |  Rule: priority=${PRIORITY} actions=NORMAL"
echo "============================================================"
echo ""

# ── 1. Pre-check: OVS bridge exists ─────────────────────────────────────────
echo "[1/5] Checking OVS bridge ${BRIDGE}..."
if ! sudo ovs-vsctl br-exists "${BRIDGE}" 2>/dev/null; then
    echo "  ❌ FATAL: Bridge ${BRIDGE} does not exist. Run start_project.sh first."
    exit 1
fi
echo "  ✅ Bridge ${BRIDGE} exists."

# ── 2. Idempotency check ─────────────────────────────────────────────────────
echo ""
echo "[2/5] Checking if baseline flow already installed..."
if sudo ovs-ofctl dump-flows "${BRIDGE}" -O OpenFlow13 2>/dev/null \
    | grep -qi "priority=${PRIORITY}.*actions=normal\|actions=normal.*priority=${PRIORITY}"; then
    echo "  ✅ Priority-${PRIORITY} NORMAL flow already present — nothing to do."
    ALREADY_INSTALLED=true
else
    ALREADY_INSTALLED=false
    echo "  ⚠️  No priority-${PRIORITY} NORMAL flow found. Installing..."
fi

# ── 3. Install flow ───────────────────────────────────────────────────────────
if [ "${ALREADY_INSTALLED}" = "false" ]; then
    echo ""
    echo "[3/5] Installing forwarding baseline flow..."
    sudo ovs-ofctl add-flow "${BRIDGE}" "${FLOW_SPEC}" -O OpenFlow13
    echo "  ✅ Flow installed: ${FLOW_SPEC}"
else
    echo ""
    echo "[3/5] Skipping installation (already present)."
fi

# ── 4. Verify installation ───────────────────────────────────────────────────
echo ""
echo "[4/5] Verifying installation..."
INSTALLED=$(sudo ovs-ofctl dump-flows "${BRIDGE}" -O OpenFlow13 2>/dev/null \
    | grep -i "priority=${PRIORITY}" | grep -ci "actions=normal" || true)

if [ "${INSTALLED}" -ge 1 ]; then
    echo "  ✅ VERIFIED: priority=${PRIORITY} NORMAL flow is present."
else
    echo "  ❌ FAIL: Flow not found after install. Check OVS logs."
    exit 2
fi

# ── 5. Quick connectivity test ───────────────────────────────────────────────
echo ""
echo "[5/5] Quick connectivity test via ovs-router..."
if ping -c 2 -W 3 -I ovs-router 8.8.8.8 >/dev/null 2>&1; then
    echo "  ✅ Internet reachable via ovs-router (NAT forwarding working)."
else
    echo "  ⚠️  Internet still unreachable via ovs-router."
    echo "      This may be normal if no SDN hosts are actively sending traffic."
    echo "      Try pinging from a Mininet host to generate traffic."
fi

# ── Summary ──────────────────────────────────────────────────────────────────
echo ""
echo "============================================================"
echo "  Repair Complete."
echo "  All OVS flows (current state):"
echo "============================================================"
sudo ovs-ofctl dump-flows "${BRIDGE}" -O OpenFlow13 2>/dev/null | grep -v "NXST_FLOW\|OFPST_FLOW" | sort -t= -k2 -rn | head -20 || true
echo ""
echo "  ─── Enforcement Priority Reference ───────────────────────"
echo "  Priority 50000 : DROP (blocked hosts)"
echo "  Priority 40000 : ISOLATE"
echo "  Priority 22000 : RATE-LIMIT (meter)"
echo "  Priority   100 : NORMAL (baseline forwarding) ← just installed"
echo "  ──────────────────────────────────────────────────────────"
echo ""
echo "  Next step: run the verification script to confirm all checks pass."
echo "  sudo python3 verification/network/verify_forwarding_pipeline.py"
echo "============================================================"

#!/bin/bash
# SDN Sentinel — Clean-Room Environment Isolator (v6.0)
# Stops running services, restores baseline SDN forwarding, purges dynamic enforcement rules,
# and prepares the environment for a clean validation run.

set -e

echo "=== [CLEAN-ROOM] Initializing Environment Isolation ==="

# 1. Stop active project services
if [ -x "./stop_project.sh" ]; then
    ./stop_project.sh > /dev/null 2>&1 || true
fi

# Kill any leftover background python or node workers
pkill -f "brain/api_server.py" 2>/dev/null || true
pkill -f "brain/traffic_agent.py" 2>/dev/null || true
pkill -f "vite" 2>/dev/null || true
sleep 1

# 2. Restore baseline OpenFlow forwarding topology
if [ -x "./scripts/repair_sdn.sh" ]; then
    echo "⚙️ [CLEAN-ROOM] Restoring baseline OpenFlow & network forwarding via repair_sdn.sh..."
    ./scripts/repair_sdn.sh > /dev/null 2>&1 || true
fi

# 3. Flush dynamic rules in SDN_SENTINEL chains while preserving FORWARD jumps
echo "⚙️ [CLEAN-ROOM] Flushing dynamic enforcement rules in SDN_SENTINEL netfilter chains..."
for tool in iptables ip6tables; do
    if sudo -n $tool -N SDN_SENTINEL 2>/dev/null; then
        echo "  Created missing $tool chain SDN_SENTINEL"
    fi
    sudo -n $tool -F SDN_SENTINEL 2>/dev/null || true
    
    # Ensure FORWARD jump exists
    if ! sudo -n $tool -C FORWARD -j SDN_SENTINEL 2>/dev/null; then
        sudo -n $tool -I FORWARD 1 -j SDN_SENTINEL 2>/dev/null || true
    fi
done

# 4. Prepare evidence and logs directories
mkdir -p evidence/production_audit logs

echo "✅ [CLEAN-ROOM] Environment isolated and ready for testing."

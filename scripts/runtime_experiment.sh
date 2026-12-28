#!/bin/bash
# SDN Sentinel - L2 Forwarding Runtime Experiment
# Safely tests isolating 'proxyarp' and 'fwd' as the root cause of Wi-Fi disconnection.

ONOS_URL="http://localhost:8181/onos/v1/applications"
AUTH="-u onos:rocks"

echo "=========================================================="
echo "🧪 L2 Forwarding Runtime Experiment"
echo "=========================================================="
echo "Ensure your project is running and your phone is currently disconnected/access denied."
echo "Press [ENTER] to begin Phase 1."
read

# ---------------------------------------------------------
echo -e "\n[Phase 1] Disabling ONLY org.onosproject.proxyarp..."
curl -s -X DELETE $AUTH "$ONOS_URL/org.onosproject.proxyarp/active" > /dev/null
echo "Disabled. Please check your phone now."
echo "Wait ~10 seconds. Does the Wi-Fi connect and have Internet?"
echo "Press [ENTER] to proceed to Phase 2."
read

# ---------------------------------------------------------
echo -e "\n[Phase 2] Re-enabling proxyarp, disabling ONLY org.onosproject.fwd..."
curl -s -X POST $AUTH "$ONOS_URL/org.onosproject.proxyarp/active" > /dev/null
curl -s -X DELETE $AUTH "$ONOS_URL/org.onosproject.fwd/active" > /dev/null
echo "State swapped. Please check your phone now."
echo "Wait ~10 seconds. Does the Wi-Fi connect and have Internet?"
echo "Press [ENTER] to proceed to Phase 3."
read

# ---------------------------------------------------------
echo -e "\n[Phase 3] Disabling BOTH proxyarp and fwd..."
curl -s -X DELETE $AUTH "$ONOS_URL/org.onosproject.proxyarp/active" > /dev/null
curl -s -X DELETE $AUTH "$ONOS_URL/org.onosproject.fwd/active" > /dev/null
echo "Both disabled. Please check your phone now."
echo "Wait ~10 seconds. Does the Wi-Fi connect and have Internet?"
echo "Press [ENTER] to restore original state."
read

# ---------------------------------------------------------
echo -e "\n[Cleanup] Restoring both applications to ACTIVE..."
curl -s -X POST $AUTH "$ONOS_URL/org.onosproject.proxyarp/active" > /dev/null
curl -s -X POST $AUTH "$ONOS_URL/org.onosproject.fwd/active" > /dev/null
echo "Experiment complete. Original state restored."
echo "=========================================================="
echo "Please tell Antigravity which Phase (if any) restored your Wi-Fi!"

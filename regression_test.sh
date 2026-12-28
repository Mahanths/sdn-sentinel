#!/bin/bash
set -e

echo "==========================================="
echo "RUNNING REGRESSION TEST: 5 STARTUP CYCLES"
echo "==========================================="

for cycle in {1..5}; do
    echo ""
    echo "--- CYCLE $cycle ---"
    
    # 1. Kill backend
    ./kill_backend.sh >/dev/null 2>&1
    sleep 1

    # 2. Start backend
    ./run_backend.sh >/dev/null 2>&1
    sleep 2

    PID=$(cat logs/backend.pid 2>/dev/null || pgrep -f "brain/api_server.py" || true)
    if [ -z "$PID" ]; then
        echo "❌ Fail: Backend did not start in cycle $cycle"
        exit 1
    fi
    echo "Backend started with PID $PID. Polling for readiness..."

    # 3. Wait for READY (max 120s)
    is_ready=0
    for i in {1..120}; do
        code=$(curl -s -m 2 -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
        if [ "$code" = "200" ]; then
            is_ready=1
            echo "✅ Backend reached READY state at iteration $i"
            break
        fi
        sleep 1
    done

    if [ "$is_ready" -ne 1 ]; then
        echo "❌ Fail: Backend did not transition to READY in cycle $cycle"
        exit 1
    fi

    # Allow startup discovery queue backlog to process completely
    echo "Waiting for ONOS synchronization..."
    python3 -c '
import urllib.request
import json
import time
import sys

for i in range(15):
    try:
        req = urllib.request.Request("http://localhost:8181/onos/v1/hosts")
        import base64
        auth = base64.b64encode(b"onos:rocks").decode("utf-8")
        req.add_header("Authorization", f"Basic {auth}")
        onos_resp = urllib.request.urlopen(req, timeout=2)
        onos_data = json.loads(onos_resp.read())
        onos_macs = {h["mac"].lower() for h in onos_data.get("hosts", [])}

        api_resp = urllib.request.urlopen("http://localhost:5000/hosts", timeout=2)
        api_data = json.loads(api_resp.read())
        api_macs = {h["mac"].lower() for h in api_data if "mac" in h}

        if onos_macs and onos_macs.issubset(api_macs):
            print("✅ Synchronization complete")
            sys.exit(0)
    except Exception as e:
        pass
    time.sleep(1)

print("❌ Fail: Synchronization timed out")
sys.exit(1)
' || exit 1

    # 4. Measure latency on /ready
    t0=$(date +%s.%N)
    code=$(curl -s -m 2 -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
    t1=$(date +%s.%N)
    elapsed_ready=$(echo "$t1 - $t0" | bc)
    echo "Ready check: HTTP $code, latency: ${elapsed_ready}s"
    if [ "$code" != "200" ]; then
        echo "❌ Fail: Ready check returned status $code"
        exit 1
    fi

    # 5. Measure latency on /health
    t0=$(date +%s.%N)
    code=$(curl -s -m 2 -o /dev/null -w "%{http_code}" http://localhost:5000/health || echo "000")
    t1=$(date +%s.%N)
    elapsed_health=$(echo "$t1 - $t0" | bc)
    echo "Health check: HTTP $code, latency: ${elapsed_health}s"
    if [ "$code" != "200" ]; then
        echo "❌ Fail: Health check returned status $code"
        exit 1
    fi

    # 6. Test /register_observation
    t0=$(date +%s.%N)
    curl -s -m 10 -X POST -H "Content-Type: application/json" -d '{"mac": "ea:56:04:c1:31:3b", "ip": "10.10.10.103", "source": "tplink_observed"}' http://localhost:5000/register_observation > logs/obs_res.txt &
    CURL_PID=$!
    sleep 3
    echo "Triggering thread dump via SIGUSR1..."
    kill -USR1 $PID
    sleep 3
    wait $CURL_PID || true
    code=$(cat logs/obs_res.txt)
    t1=$(date +%s.%N)
    elapsed_obs=$(echo "$t1 - $t0" | bc)
    echo "Register observation result: '$code', latency: ${elapsed_obs}s"
    echo "=== THREAD DUMP / LOG TAIL ==="
    tail -n 150 logs/backend.log
    echo "=============================="
    if [[ "$code" != *"success"* ]]; then
        echo "❌ Fail: Register observation returned '$code'"
        exit 1
    fi

    # 7. Test /sdn/snapshot
    t0=$(date +%s.%N)
    code=$(curl -s -m 2 -o /dev/null -w "%{http_code}" http://localhost:5000/sdn/snapshot || echo "000")
    t1=$(date +%s.%N)
    elapsed_snap=$(echo "$t1 - $t0" | bc)
    echo "SDN Snapshot: HTTP $code, latency: ${elapsed_snap}s"
    if [ "$code" != "200" ]; then
        echo "❌ Fail: SDN Snapshot returned status $code"
        exit 1
    fi

    # 8. Clean shutdown
    ./kill_backend.sh >/dev/null 2>&1
    echo "✅ Cycle $cycle completed successfully."
done

echo ""
echo "==========================================="
echo "🎉 ALL 5 CYCLES PASSED SUCCESSFULLY!"
echo "==========================================="

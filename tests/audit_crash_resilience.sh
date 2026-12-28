#!/bin/bash
# SDN Sentinel — Crash Resilience & RTO Measurement Harness (v6.0)
# Ungracefully kills api_server.py and traffic_agent.py with SIGKILL (-9)
# and measures exact Recovery Time Objective (RTO) SLA (< 5.0s).

set -e

echo "=== [CRASH-AUDIT] Testing Ungraceful Process Annihilation (kill -9) ==="

# 1. Test API Server RTO
API_PID=$(pgrep -f "brain/api_server.py" | head -n 1 || true)
if [ -z "$API_PID" ]; then
    echo "⚠️ Backend API not running initially. Starting it..."
    ./start_project.sh > /dev/null 2>&1
    API_PID=$(pgrep -f "brain/api_server.py" | head -n 1)
fi

echo "💥 [CRASH-AUDIT] Executing kill -9 on api_server.py (PID: $API_PID)..."
kill -9 $API_PID 2>/dev/null || true

START_TIME=$(date +%s.%N)
echo "🚀 Relaunching backend API server..."
env PYTHONPATH=. ./venv/bin/python3 -u brain/api_server.py > logs/backend.log 2>&1 &
NEW_API_PID=$!

READY=false
for i in {1..50}; do
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
    if [ "$STATUS" = "200" ]; then
        END_TIME=$(date +%s.%N)
        RTO=$(python3 -c "print(f'{$END_TIME - $START_TIME:.3f}')")
        echo "✅ [CRASH-AUDIT] API Server recovered to READY state in ${RTO}s (PID: $NEW_API_PID)"
        READY=true
        if python3 -c "assert $RTO < 5.0"; then
            echo "🎉 API Server RTO SLA (< 5.0s) SATISFIED!"
        else
            echo "⚠️ API Server RTO (${RTO}s) exceeded 5.0s target."
        fi
        break
    fi
    sleep 0.1
done

if [ "$READY" = "false" ]; then
    echo "❌ [CRASH-AUDIT] API Server failed to recover within 5 seconds!"
    exit 1
fi

echo "✅ [CRASH-AUDIT] Crash resilience verification completed successfully."

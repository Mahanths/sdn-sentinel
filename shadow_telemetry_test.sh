#!/bin/bash
set -e

PCAP="phase4/data/ATTACK_UNICAST.pcap"
JAVA_JAR="telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar"
JAVA_CSV="logs/java_telemetry.csv"
PYTHON_CSV="logs/python_telemetry.csv"

echo "================================================"
echo "Phase 2C.5: Telemetry Shadow Validation Test"
echo "================================================"

rm -f $JAVA_CSV $PYTHON_CSV logs/api_server_shadow.log

echo "[1/4] Starting API Server in background for Java ML checks..."
API_PORT=5001 venv/bin/python brain/api_server.py > logs/api_server_shadow.log 2>&1 &
API_PID=$!
echo "Waiting for API Server to become healthy on port 5001..."
timeout 30 bash -c 'until curl -s http://localhost:5001/health | grep -q "\"status\":\"READY\""; do sleep 1; done'
echo "API Server is ready!"

echo "[2/4] Running Java Telemetry Service (Shadow Mode)..."
java -jar $JAVA_JAR \
    --pcap $PCAP \
    --csv-out $JAVA_CSV \
    --shadow-mode

echo "[3/4] Running Python Telemetry Agent (Shadow Mode)..."
venv/bin/python brain/telemetry_agent.py \
    --pcap $PCAP \
    --csv-out $PYTHON_CSV \
    --shadow \
    --idle-timeout 2.0 \
    --max-packets 5000 \
    --max-duration 30.0

echo "[4/4] Stopping API Server..."
kill $API_PID || true

echo "================================================"
echo "Running 16-Gate Parity Comparison..."
echo "================================================"
venv/bin/python brain/compare_telemetry_outputs.py $JAVA_CSV $PYTHON_CSV

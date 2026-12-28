#!/bin/bash
cd /home/mahanth-s/sdnproject

echo "========== TELEMETRY EVALUATION =========="
grep -n -A120 -B20 "def _evaluate_flow" brain/telemetry_agent.py

echo "========== FLOW CREATION =========="
grep -n -A120 -B20 "def _process_packet" brain/telemetry_agent.py

echo "========== EXPIRATION =========="
grep -n -A100 -B20 "def _check_expirations" brain/telemetry_agent.py

echo "========== TINY FLOW =========="
grep -n -A50 -B20 "def _is_tiny_flow" brain/telemetry_agent.py

echo "========== OBSERVE_PACKET =========="
grep -n -A160 -B20 "def observe_packet" brain/unified_feature_extractor.py

echo "========== FEATURE VECTOR =========="
grep -n -E "FEATURE|features|return" brain/unified_feature_extractor.py | tail -n 100

echo "========== EXTRACTOR CONFIG =========="
grep -n -E "40|feature_names|FEATURE_NAMES|schema|return.*features" brain/unified_feature_extractor.py

echo "========== LIVE INFERENCE =========="
grep -n -A220 -B30 "class VolumetricInferenceEngine" brain/live_inference.py

echo "========== INFERENCE ENGINES =========="
grep -n -E "predict|decision_function|feature|41|40|threshold|XGBoost|Isolation" brain/live_inference.py

echo "========== MODELS =========="
grep -n -A100 -B20 "isolation_forest.pkl\|xgboost_hybrid_41.json" brain/live_inference.py
find /home/mahanth-s/sdnproject -type f \( -name "isolation_forest.pkl" -o -name "xgboost_hybrid_41.json" \) -printf '%p %s bytes\n'

echo "========== THREAD STATUS =========="
PID=$(pgrep -f 'brain/telemetry_agent.py' | head -1)
echo "PID=$PID"
ps -T -p "$PID" -o pid,tid,stat,etime,comm 2>/dev/null || true
echo "===== RECENT ERRORS ====="
grep -n -A15 -B10 -E "Traceback|TypeError|ValueError|Exception|ERROR|DEAD" /home/mahanth-s/sdnproject/logs/telemetry_agent.log | tail -n 150

echo "========== FORCE FLOW =========="
ping -c 10 10.10.10.103 > /dev/null 2>&1
sleep 5
tail -n 40 /home/mahanth-s/sdnproject/logs/telemetry_agent.log
grep -E "METRICS|HEALTH|Prediction|Inference|Publish|ERROR|Exception|Traceback" /home/mahanth-s/sdnproject/logs/telemetry_agent.log | tail -n 50

echo "========== FEATURE LOGGING =========="
grep -Ei "feature|vector|schema|inference|IF|XGB|score|prediction|confidence" /home/mahanth-s/sdnproject/logs/telemetry_agent.log | tail -n 100

echo "========== PUBLISHER =========="
grep -n -A180 -B30 "def _publish\|def _publisher\|PublisherThread" brain/telemetry_agent.py
grep -n -A40 -B20 "prediction/ingest" brain/telemetry_agent.py

echo "========== ONOS HISTORY =========="
curl -u onos:rocks -s http://127.0.0.1:8181/onos/sdnsentinel/prediction/history | tail -c 5000

echo "========== BACKEND =========="
ss -lntp 2>/dev/null | grep ':5000' || true
curl -i http://127.0.0.1:5000/health 2>/dev/null || true
ps -eo pid,lstart,args | grep '[a]pi_server.py'

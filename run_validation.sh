#!/bin/bash
echo "Fetching Pipeline Audit Metrics..."
curl -s http://localhost:5000/pipeline/audit | jq .
echo ""
echo "Extracting Telemetry Lifecycle Samples..."
grep "LIFECYCLE_SAMPLE" /home/mahanth-s/sdnproject/telemetry-service/logs/telemetry.log | head -n 10

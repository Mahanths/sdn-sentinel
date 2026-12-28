#!/bin/bash
set -e
echo "Running TEST 12: Queue Saturation (Simulating 10ms processing per volumetric packet)"

cd telemetry-service
java -cp target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar org.sdnsentinel.telemetry.TelemetryServiceApp --pcap ../synflood.pcap --csv-out /dev/null --dump-features > logs_test12.txt 2>&1
cat logs_test12.txt | grep -E "Dropped|Capture loop|Exiting"
cd ..


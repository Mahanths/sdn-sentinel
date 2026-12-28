#!/bin/bash
set -e
echo "Running TEST 0: Legacy Regression"

# Run with Volumetric ENABLED (current state)
echo "Running with volumetric ENABLED..."
cd telemetry-service
java -cp target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar org.sdnsentinel.telemetry.TelemetryServiceApp --pcap ../normal.pcap --csv-out ../normal_enabled.csv --dump-features
java -cp target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar org.sdnsentinel.telemetry.TelemetryServiceApp --pcap ../synflood.pcap --csv-out ../flood_enabled.csv --dump-features
cd ..

# Now disable Volumetric
echo "Disabling volumetric layer..."
sed -i 's/volumetricExecutor.submit(volumetricAssembler);/\/\/volumetricExecutor.submit(volumetricAssembler);/g' telemetry-service/src/main/java/org/sdnsentinel/telemetry/CaptureManager.java
cd telemetry-service
mvn clean compile package -DskipTests > /dev/null 2>&1
echo "Running with volumetric DISABLED..."
java -cp target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar org.sdnsentinel.telemetry.TelemetryServiceApp --pcap ../normal.pcap --csv-out ../normal_disabled.csv --dump-features
java -cp target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar org.sdnsentinel.telemetry.TelemetryServiceApp --pcap ../synflood.pcap --csv-out ../flood_disabled.csv --dump-features

# Re-enable Volumetric
sed -i 's/\/\/volumetricExecutor.submit(volumetricAssembler);/volumetricExecutor.submit(volumetricAssembler);/g' src/main/java/org/sdnsentinel/telemetry/CaptureManager.java
mvn clean compile package -DskipTests > /dev/null 2>&1
cd ..

echo "Comparing CSVs..."
diff normal_enabled.csv normal_disabled.csv && echo "✅ Normal traffic features match exactly" || echo "❌ Normal traffic features differ"
diff flood_enabled.csv flood_disabled.csv && echo "✅ SYN flood features match exactly" || echo "❌ SYN flood features differ"


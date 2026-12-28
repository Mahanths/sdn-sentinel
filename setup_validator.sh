#!/bin/bash
set -e

echo "Setting up Standalone ML Validation Framework..."

cd /home/mahanth-s/sdnproject/sdn-sentinel-ml-validator

# Create resources dir
mkdir -p src/main/resources/models

# Copy models from ONOS app
cp /home/mahanth-s/sdnproject/onos-security-app/src/main/resources/models/anomaly_pipeline_v2.pmml src/main/resources/models/
cp /home/mahanth-s/sdnproject/onos-security-app/src/main/resources/models/xgboost_v2.pmml src/main/resources/models/
cp /home/mahanth-s/sdnproject/onos-security-app/src/main/resources/models/scaler_v2.json src/main/resources/models/

echo "Copied PMML models and scaler JSON."

echo "Compiling Maven Project (this might take a minute)..."
mvn clean package -DskipTests

echo ""
echo "==================================================="
echo "Standalone ML Validation Framework Built Successfully!"
echo "==================================================="
echo ""
echo "To validate against a PCAP file:"
echo "  sudo java -jar /home/mahanth-s/sdnproject/sdn-sentinel-ml-validator/target/sdn-sentinel-ml-validator-1.0-SNAPSHOT-jar-with-dependencies.jar my_capture.pcap"
echo ""
echo "To capture live traffic from an interface (e.g., eth0):"
echo "  sudo java -jar /home/mahanth-s/sdnproject/sdn-sentinel-ml-validator/target/sdn-sentinel-ml-validator-1.0-SNAPSHOT-jar-with-dependencies.jar eth0"
echo ""
echo "Results will be saved to predictions.csv"

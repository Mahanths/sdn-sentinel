import subprocess
import time
import requests

print("Starting API Server...")
server_process = subprocess.Popen(["python3", "brain/api_server.py"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

# Wait for server to be ready
ready = False
for _ in range(30):
    try:
        if requests.get("http://localhost:5000/health").status_code == 200:
            ready = True
            break
    except Exception:
        pass
    time.sleep(1)

if not ready:
    print("API Server failed to start")
    server_process.kill()
    exit(1)

print("API Server is up. Running TelemetryServiceApp with volumetric ingestion...")
telemetry_process = subprocess.run([
    "java", "-cp", "telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar",
    "org.sdnsentinel.telemetry.TelemetryServiceApp", "--pcap", "synflood.pcap", "--csv-out", "/dev/null"
], capture_output=True, text=True)

# Kill server
server_process.terminate()
stdout, stderr = server_process.communicate()

print("=== TELEMETRY LOGS ===")
for line in telemetry_process.stdout.split('\n'):
    if "Dropped" in line or "Volumetric" in line:
        print(line)
for line in telemetry_process.stderr.split('\n'):
    if "Dropped" in line or "Volumetric" in line:
        print(line)

print("=== API SERVER LOGS ===")
for line in stdout.split('\n') + stderr.split('\n'):
    if "volumetric" in line.lower() or "ingest" in line.lower():
        print(line)


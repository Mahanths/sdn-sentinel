with open("telemetry-service/src/main/java/org/sdnsentinel/telemetry/CaptureManager.java", "r") as f:
    content = f.read()

content = content.replace('"http://127.0.0.1:5000/volumetric/ingest", null', '"http://127.0.0.1:5000/volumetric/ingest", "test-key-123"')

with open("telemetry-service/src/main/java/org/sdnsentinel/telemetry/CaptureManager.java", "w") as f:
    f.write(content)

with open("telemetry-service/src/main/java/org/sdnsentinel/telemetry/CaptureManager.java", "r") as f:
    content = f.read()

# Add log on shutdown
if "log.info(\"Total Volumetric Packets Dropped: {}\", volumetricPacketDrops.get());" not in content:
    content = content.replace(
        "volumetricExecutor.shutdownNow();",
        "volumetricExecutor.shutdownNow();\n        log.info(\"Total Volumetric Packets Dropped: {}\", volumetricPacketDrops.get());"
    )

with open("telemetry-service/src/main/java/org/sdnsentinel/telemetry/CaptureManager.java", "w") as f:
    f.write(content)

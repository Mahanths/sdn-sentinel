import re

with open("telemetry-service/src/main/java/org/sdnsentinel/telemetry/VolumetricAssembler.java", "r") as f:
    content = f.read()

# Add Thread.sleep(100) before processing
content = content.replace("processPacket(cp.getPacket(), currentWindowStartMs, pktTime);", "try { Thread.sleep(10); } catch(Exception e) {} processPacket(cp.getPacket(), currentWindowStartMs, pktTime);")

with open("telemetry-service/src/main/java/org/sdnsentinel/telemetry/VolumetricAssembler.java", "w") as f:
    f.write(content)

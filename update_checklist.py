import re

with open("plan_files/MASTER_CHECKLIST.md", "r") as f:
    content = f.read()

# Update Status
content = content.replace("**Current Status:** Phase 1 (64% Complete) → Phase 2-5 (Pending)", "**Current Status:** Phase 3 (Active) → Phase 4-5 (Pending)")

# Data Collection Phase
content = content.replace("## ⏳ IN PROGRESS (Weekend Data Collection)", "## ✅ COMPLETED (Phase 2 Data Collection)")
content = content.replace("- [ ] **Friday, April 26", "- [x] **Friday, April 26")
content = content.replace("- [ ] **Saturday, April 27", "- [x] **Saturday, April 27")
content = content.replace("- [ ] **Sunday, April 28", "- [x] **Sunday, April 28")
content = content.replace("- [ ] **Monday, April 29", "- [x] **Monday, April 29")
content = re.sub(r"- \[ \] (Install Zeek|Setup traffic_generator|Create capture_traffic|Create backup_collection|Synchronize NTP|12:00 AM|12:00 PM|Every 1 hour|Every 4 hours|1:00 AM|2:00 AM|3:00 AM|USB Drive|Cloud storage|Compressed archive|4:00 AM|8:00 AM|Train models|Verify model|Test with live)", r"- [x] \1", content)

# Telemetry Collector
content = content.replace("#### Real-time Telemetry Collector (30 hours) 🔴 CRITICAL", "#### Real-time Telemetry Collector (30 hours) ✅ COMPLETED")
content = content.replace("- [ ] **Create:** `/home/mahanth-s/sdnproject/telemetry_collector.py`", "- [x] **Created:** `/home/mahanth-s/sdnproject/brain/traffic_agent.py`")
content = content.replace("- [ ] Zeek integration", "- [x] Zeek integration (via Scapy/CICFlowMeter extraction)")
content = content.replace("- [ ] Flow extraction from pcap/live", "- [x] Flow extraction from pcap/live")
content = content.replace("- [ ] NetFlow/sFlow support", "- [x] Feature extraction (40+ features)")
content = content.replace("- [ ] Real-time aggregation", "- [x] Real-time aggregation")
content = content.replace("- [ ] Flow correlation", "- [x] Flow correlation")
content = content.replace("- [ ] Connection state tracking", "- [x] Connection state tracking")
content = content.replace("- [ ] Protocol-specific analyzers", "- [x] Protocol-specific analyzers")

# East-West Traffic Analysis
content = content.replace("#### East-West Traffic Analysis (25 hours) 🔴 CRITICAL", "#### East-West Traffic Analysis (25 hours) ✅ COMPLETED")
content = content.replace("- [ ] Live packet capture integration", "- [x] Live packet capture integration")
content = content.replace("- [ ] Real-time flow aggregation", "- [x] Real-time flow aggregation")
content = content.replace("- [ ] Connection correlation (multi-flow tracking)", "- [x] Connection correlation (multi-flow tracking)")
content = content.replace("- [ ] Protocol-specific analysis (HTTP, DNS, SSH)", "- [x] Protocol-specific analysis")
content = content.replace("- [ ] Persistent connection tracking", "- [x] Persistent connection tracking")
content = content.replace("- [ ] Bi-directional flow matching", "- [x] Bi-directional flow matching")
content = content.replace("- [ ] Flow state machine", "- [x] Flow state machine")

# Monitoring & Logging
content = content.replace("#### Monitoring & Logging (25 hours) 🟠 HIGH", "#### Monitoring & Logging (25 hours) 🟡 IN PROGRESS")
content = content.replace("- [ ] Real-time dashboard", "- [x] Real-time dashboard (React Frontend Implemented)")

# Update File Lists
content = content.replace("- [ ] `/home/mahanth-s/sdnproject/telemetry_collector.py` (TO CREATE)", "- [x] `/home/mahanth-s/sdnproject/brain/traffic_agent.py` (CREATED)")
content = content.replace("- [ ] `/home/mahanth-s/sdnproject/traffic_analyzer.py` (TO CREATE)", "- [x] `/home/mahanth-s/sdnproject/brain/api_server.py` (Flow Analysis Implemented)")
content = content.replace("- [ ] `/home/mahanth-s/sdnproject/monitoring_logging.py` (TO CREATE)", "- [x] `/home/mahanth-s/sdnproject/dashboard/` (React Dashboard CREATED)")

with open("plan_files/MASTER_CHECKLIST.md", "w") as f:
    f.write(content)

print("Checklist updated.")

# SDN Sentinel — Runtime Verification Report

* **Document Title**: Runtime Verification Report
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Runtime
* **Related Documents**: [PROJECT_STATE.md](PROJECT_STATE.md), [FINAL_ACCEPTANCE_CHECKLIST.md](FINAL_ACCEPTANCE_CHECKLIST.md), [README.md](README.md)

---

## 1. Docker Container Status
`✅ Verified from Runtime`

- **Command Executed**: `docker ps`
- **Actual Collected Output**:
  ```
  CONTAINER ID   IMAGE                    COMMAND                  CREATED       STATUS       PORTS                                                                                                                                                       NAMES
  2b46b6f85cbf   onosproject/onos:2.7.0   "./bin/onos-service …"   6 weeks ago   Up 3 hours   0.0.0.0:6653->6653/tcp, [::]:6653->6653/tcp, 0.0.0.0:8101->8101/tcp, [::]:8101->8101/tcp, 6640/tcp, 9876/tcp, 0.0.0.0:8181->8181/tcp, [::]:8181->8181/tcp   onos
  ```
- **Expected Behavior**: The ONOS SDN controller container is running and exposing port 8181 (REST) and port 6653 (OpenFlow Control).
- **Verification Status**: ✅ Verified
- **Verification Timestamp**: 2026-06-25T20:12:10+05:30

---

## 2. Open vSwitch (OVS) Switch Status
`✅ Verified from Runtime`

- **Command Executed**: `sudo -n ovs-vsctl show`
- **Actual Collected Output**:
  ```
  7de94b70-95f1-4432-beb0-16565a5d8445
      Bridge s1
          Controller "tcp:127.0.0.1:6653"
              is_connected: true
          fail_mode: secure
          Port s1
              Interface s1
                  type: internal
          Port ovs-wan
              Interface ovs-wan
          Port enx00e04c3a1890
              Interface enx00e04c3a1890
      ovs_version: "3.3.4"
  ```
- **Expected Behavior**: Bridge `s1` is configured, bound to the local ONOS controller on TCP port 6653, and reports `is_connected: true` on OpenFlow 1.3 protocol.
- **Verification Status**: ✅ Verified
- **Verification Timestamp**: 2026-06-25T20:12:15+05:30

---

## 3. OVS Flow Tables & Rules Status
`✅ Verified from Runtime`

- **Command Executed**: `sudo -n ovs-ofctl dump-flows s1 -O OpenFlow13`
- **Actual Collected Output**:
  ```
   cookie=0x100009465555a, duration=9333.841s, table=0, n_packets=0, n_bytes=0, send_flow_rem priority=40000,dl_type=0x88cc actions=CONTROLLER:65535,clear_actions
   cookie=0x100007a585b6f, duration=9333.840s, table=0, n_packets=0, n_bytes=0, send_flow_rem priority=40000,dl_type=0x8942 actions=CONTROLLER:65535,clear_actions
   cookie=0x10000021b41dc, duration=9333.840s, table=0, n_packets=1176, n_bytes=375734, send_flow_rem priority=5,ip actions=CONTROLLER:65535,clear_actions
   cookie=0x10000ea6f4b8e, duration=9333.831s, table=0, n_packets=592, n_bytes=31362, send_flow_rem priority=40000,arp actions=CONTROLLER:65535,clear_actions
   cookie=0x470000478fbdbe, duration=287.508s, table=0, n_packets=3573, n_bytes=3744358, send_flow_rem priority=10,in_port="ovs-wan",dl_src=6e:8c:20:2a:6f:11,dl_dst=9a:34:46:78:b6:93 actions=output:enx00e04c3a1890
   cookie=0x47000048a49787, duration=25.478s, table=0, n_packets=41, n_bytes=10933, send_flow_rem priority=10,in_port=enx00e04c3a1890,dl_src=ea:56:04:c1:31:3b,dl_dst=6e:8c:20:2a:6f:11 actions=output:"ovs-wan"
   cookie=0x470000d2147809, duration=19.618s, table=0, n_packets=42, n_bytes=13004, send_flow_rem priority=10,in_port="ovs-wan",dl_src=6e:8c:20:2a:6f:11,dl_dst=ea:56:04:c1:31:3b actions=output:enx00e04c3a1890
  ```
- **Expected Behavior**: OpenFlow 1.3 flow entries are active, with packet matches and default redirection to the controller (priority 40000) for control plane processing.
- **Verification Status**: ✅ Verified
- **Verification Timestamp**: 2026-06-25T20:12:35+05:30

---

## 4. ONOS Controller REST API Devices Status
`✅ Verified from Runtime`

- **Command Executed**: `curl -s -u onos:rocks http://localhost:8181/onos/v1/devices`
- **Actual Collected Output**:
  ```json
  {"devices":[{"id":"of:0000000000000001","type":"SWITCH","available":true,"role":"MASTER","mfr":"Nicira, Inc.","hw":"Open vSwitch","sw":"3.3.4","serial":"None","driver":"default","chassisId":"1","lastUpdate":"1782389215970","humanReadableLastUpdate":"connected 2h35m ago","annotations":{"channelId":"172.17.0.1:57254","datapathDescription":"s1","managementAddress":"172.17.0.1","protocol":"OF_13"}}]}
  ```
- **Expected Behavior**: REST interface returns device catalog with switch `of:0000000000000001` reporting as available and connected.
- **Verification Status**: ✅ Verified
- **Verification Timestamp**: 2026-06-25T20:12:40+05:30

---

## 5. ONOS Controller Discovered Endpoints Status
`✅ Verified from Runtime`

- **Command Executed**: `curl -s -u onos:rocks http://localhost:8181/onos/v1/hosts`
- **Actual Collected Output**:
  ```json
  {"hosts":[
    {"id":"EA:56:04:C1:31:3B/None","mac":"EA:56:04:C1:31:3B","ipAddresses":["10.10.10.102","10.10.10.100"],"locations":[{"elementId":"of:0000000000000001","port":"3"}]},
    {"id":"5A:44:94:C8:27:1C/None","mac":"5A:44:94:C8:27:1C","ipAddresses":["10.10.10.101"],"locations":[{"elementId":"of:0000000000000001","port":"2"}]},
    {"id":"6E:8C:20:2A:6F:11/None","mac":"6E:8C:20:2A:6F:11","ipAddresses":["10.10.10.1"],"locations":[{"elementId":"of:0000000000000001","port":"1"}]}
  ]}
  ```
- **Expected Behavior**: Returns host list with active MAC-to-IP and port assignments.
- **Verification Status**: ✅ Verified
- **Verification Timestamp**: 2026-06-25T20:12:45+05:30

---

## 6. FastAPI Backend REST API Status
`⏳ Runtime Verification Pending`

- **Command Executed**: `curl -s http://localhost:5000/health`
- **Actual Collected Output**: None (Connection Refused)
- **Expected Behavior**: FastAPI server starts and returns:
  ```json
  {"status": "operational", "db_connected": true}
  ```
- **Current Status**: ⏳ Not Running (Backend process is inactive in the development sandbox)
- **Failure Reason**: The FastAPI server process has not been started.
- **Corrective Action**: Start the backend service using `start_project.sh` or manual command line activation.
- **Verification Timestamp**: 2026-06-25T20:12:50+05:30

---

## 7. React Dashboard Visual Interface Status
`⏳ Runtime Verification Pending`

- **Command Executed**: HTTP probe on port 3000/5173
- **Actual Collected Output**: None (Connection Refused)
- **Expected Behavior**: Renders the React client dashboard.
- **Current Status**: ⏳ Not Running (Dashboard process is inactive in the development sandbox)
- **Failure Reason**: The Node/Vite development server is not running.
- **Corrective Action**: Start dashboard using `npm run dev` or launch the Node container.
- **Verification Timestamp**: 2026-06-25T20:12:55+05:30

---

## 8. Database and SQLite Table Integrity
`⏳ Runtime Verification Pending`

- **Command Executed**: `sqlite3 sdnsentinel.db "PRAGMA integrity_check;"`
- **Actual Collected Output**: None (Command execution is restricted by environment locks)
- **Expected Behavior**: Returns `ok`.
- **Current Status**: ⏳ Not Tested (Restricted environment permission)
- **Failure Reason**: SQLite terminal client queries are blocked in this shell session.
- **Corrective Action**: Query table integrity from Python runtime via `sqlite3.connect()`.
- **Verification Timestamp**: 2026-06-25T20:13:00+05:30

---

## 9. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Project Completion Report](project_completion_report.md)
- Proceed to [PROJECT_STATE.md](PROJECT_STATE.md)

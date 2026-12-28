# SDN Sentinel — Startup & Boot Guide

* **Document Title**: Startup & Boot Guide
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [RECOVERY_GUIDE.md](RECOVERY_GUIDE.md), [README.md](README.md)

---

## 1. Prerequisites & Environment Check
`✅ Verified from Source Code`

Before starting, verify that the host machine satisfies the following hardware and software requirements:

- **Operating System**: Linux (Ubuntu 20.04/22.04 LTS recommended).
- **Core Dependencies**:
  - Python $\ge$ 3.10
  - Node.js $\ge$ 18 & npm $\ge$ 9
  - Docker Engine $\ge$ 24.0 & Docker Compose v2
  - Open vSwitch $\ge$ 3.0
- **Privilege Level**: Root/sudo access (required for packet sniffing and virtual interface configuration).

---

## 2. Boot & Startup Sequence
`✅ Verified from Source Code`

Follow the sequence below to initialize all subsystems:

### Step 2.1: Open vSwitch Configuration
Initialize the local Open vSwitch bridge and connect it to the controller port:
```bash
# 1. Start the Open vSwitch service
sudo systemctl start openvswitch-switch

# 2. Create the s1 bridge
sudo ovs-vsctl add-br s1

# 3. Configure the bridge to connect to the local ONOS controller
sudo ovs-vsctl set-controller s1 tcp:127.0.0.1:6653

# 4. Set OpenFlow 1.3 protocol and secure fail mode
sudo ovs-vsctl set bridge s1 protocols=OpenFlow13
sudo ovs-vsctl set bridge s1 fail_mode=secure
```

### Step 2.2: Docker Infrastructure Startup
Launch the ONOS SDN controller container using Docker Compose:
```bash
# Start ONOS container in the background
docker-compose up -d onos
```
Verify the container status:
```bash
docker ps --filter "name=onos"
```

### Step 2.3: Database Initialization
Initialize the SQLite schema before launching the API:
```bash
# Run the database setup script to create tables and indexes
python3 -m brain.database
```

### Step 2.4: FastAPI Backend Startup
Launch the FastAPI backend server on port 5000:
```bash
# Start uvicorn with 2 worker threads
cd brain
uvicorn api_server:app --host 0.0.0.0 --port 5000 --workers 2
```

### Step 2.5: Traffic Sniffer Agent Startup
Launch the Scapy packet capture sniffer as root:
```bash
# Sniff packets on the designated bridge
sudo python3 brain/traffic_agent.py --interface s1
```

### Step 2.6: Frontend Dashboard Startup
Start the React/Vite development server to mount the UI:
```bash
cd dashboard
npm install
npm run dev
```

---

## 3. Verification Sequence
`✅ Verified from Source Code`

Verify the system is running correctly by checking the following endpoints:

1. **ONOS REST API Connectivity**:
   ```bash
   curl -s -u onos:rocks http://localhost:8181/onos/v1/devices
   ```
2. **FastAPI Server Health**:
   ```bash
   curl -s http://localhost:5000/health
   ```
3. **Database Integrity**:
   Verify database tables exist and table schemas are correct:
   ```bash
   sqlite3 sdnsentinel.db ".tables"
   ```

---

## 4. Teardown & Shutdown Sequence
`✅ Verified from Source Code`

Follow the sequence below to stop all services:

1. **Stop Frontend**: Terminate the Vit dev server in the terminal (`Ctrl+C`).
2. **Stop Traffic Agent**: Terminate the `traffic_agent.py` process (`Ctrl+C`).
3. **Stop Backend**: Terminate the `api_server.py` process (`Ctrl+C`).
4. **Stop Docker Stack**:
   ```bash
   docker-compose down
   ```
5. **Clean OVS Interfaces**:
   ```bash
   sudo ovs-vsctl del-br s1
   ```

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Recovery Guide](RECOVERY_GUIDE.md)
- Proceed to [Engineering Guidelines](engineering_guidelines.md)

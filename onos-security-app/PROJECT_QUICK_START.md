# SDN Sentinel — Project Quick Start Guide (`Stage 4: ML Trust Pipeline`)

> [!IMPORTANT]
> **Baseline Anchor**: `v1.1-stage4-ml-trust`  
> **Inspection Status**: `APPROVED FOR INSPECTION`

---

## 1. Prerequisites
- **Operating System**: Linux (Ubuntu 20.04/22.04 LTS or compatible Debian/RHEL environment)
- **Java Development Kit (JDK)**: Java 11 or Java 17 (`openjdk-11-jdk`)
- **Maven**: Apache Maven 3.8+ (`mvn -version`)
- **Docker & Docker Compose**: Docker 20.10+ for running ONOS and Mininet containers (`docker --version`)
- **Git**: Git 2.30+ (`git --version`)

---

## 2. How to start ONOS
To launch the Open Network Operating System (ONOS 2.7.0) containerized controller instance:
```bash
cd /home/mahanth-s/sdnproject
docker-compose up -d onos
# Check logs until ONOS is fully operational
docker logs -f onos
```
*Alternatively, if running locally via clean tarball:*
```bash
cd /home/mahanth-s/onos
./bin/onos-service start
```

---

## 3. How to start Mininet
To launch the containerized or local Mininet network topology connected to the ONOS controller:
```bash
cd /home/mahanth-s/sdnproject
docker-compose up -d mininet
# Or execute the verification topology script directly
sudo python3 brain/mininet_verification.py --controller=127.0.0.1
```

---

## 4. How to install application
Compile and install the `onos-security-app` OSGi bundle into the local ONOS application repository:
```bash
cd /home/mahanth-s/sdnproject/onos-security-app
mvn clean install -DskipTests
# Push the compiled application bundle (.oar) directly to ONOS
onos-app localhost install target/onos-security-app-1.0.0-SNAPSHOT.oar
```

---

## 5. How to activate application
Activate the installed SDN Sentinel security bundle via ONOS CLI or app tool:
```bash
# Via onos-app utility
onos-app localhost activate org.sdnsentinel.security

# Or inside ONOS Karaf CLI (ssh -p 8101 onos@localhost)
app activate org.sdnsentinel.security
```

---

## 6. How to verify bundle
Check that the application is `ACTIVE` and the OSGi bundle is operational:
```bash
# Verify application state
onos localhost apps -a -s | grep sdnsentinel

# Verify OSGi bundle resolution
onos localhost bundle:list | grep onos-security-app
```

---

## 7. How to run demo
Execute the standalone Stage 4 runtime verification and demo suite:
```bash
cd /home/mahanth-s/sdnproject/onos-security-app
bash tests/run_stage4_acceptance_demo.sh
```

---

## 8. REST commands
Query the real-time security state and trust scores via the ONOS REST API:
```bash
# Get all discovered hosts with ML trust scores and assigned policies
curl -s -u onos:rocks -X GET http://localhost:8181/onos/v1/security/hosts | python3 -m json.tool

# Get current policy catalog definitions
curl -s -u onos:rocks -X GET http://localhost:8181/onos/v1/security/policies | python3 -m json.tool
```

---

## 9. How to reproduce tests
Run the complete unit, integration, and CI regression verification harness:
```bash
cd /home/mahanth-s/sdnproject/onos-security-app
# 1. Full Maven Build & Regression Check (25/25 tests)
mvn clean test

# 2. Architectural Boundary & CI Harness Check
bash tests/check_ci.sh

# 3. Repository Integrity Audit
git fsck
```

---

## 10. Expected outputs

### Demo Script Output (`bash tests/run_stage4_acceptance_demo.sh`)
```text
==========================================================
 SDN Sentinel — Stage 4 Acceptance Demonstration Suite
==========================================================

Running Stage4AcceptanceIntegrationTest... PASS
Running CI... PASS

Git tag:
v1.1-stage4-ml-trust

Current branch:
feature/stage5-policy-enforcement

========================
 STAGE 4 ACCEPTED
========================
```

### Build & Regression Output (`mvn clean test`)
```text
[INFO] Results:
[INFO] 
[INFO] Tests run: 25, Failures: 0, Errors: 0, Skipped: 0
[INFO] 
[INFO] BUILD SUCCESS
```

### Live Application Verification Output (`onos localhost apps -a -s | grep sdnsentinel`)
```text
id=org.sdnsentinel.security, state=ACTIVE, version=1.0.0.SNAPSHOT, name=SDN Sentinel Zero-Trust IDS
```

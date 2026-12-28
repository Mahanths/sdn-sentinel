# SDN Sentinel — Formal Inspection & Walkthrough Checklist (`INSPECTION_CHECKLIST.md`)

> [!IMPORTANT]
> **Deterministic Evaluation Protocol (`[ARCHITECTURE]`)**
> During college defense or enterprise security audits, this exact 4-step checklist must be executed sequentially to verify platform determinism, zero bypass enforcement, and audit completeness.

---

## Step-by-Step Inspection Execution Guide

### Step 1: Controller & Core Service Initialization (`Boot & Verification`)
- **Action**: Start ONOS controller instance and deploy `onos-security-app` (`mvn clean install -DskipTests`).
- **Expected Terminal / OSGi Output**:
  ```text
  [INFO] Bundle org.sdnsentinel.security.onos-security-app [184] started successfully.
  [INFO] EnforcementMetricsRegistryImpl activated (Single-Writer mode).
  [INFO] EnforcementEventServiceImpl activated (CopyOnWriteArraySet isolation).
  [INFO] DemoScenarioRegistryImpl activated (`7/7` scenarios bound).
  ```
- **Verification Evidence**: `check_ci.sh` returns `OVERALL_STATUS = SUCCESS` (`Exit code: 0`).

---

### Step 2: Read-Only REST & Dashboard Pre-Population Verification
- **Action**: Execute `curl -i http://localhost:8181/onos/security/dashboard/status/SYS-BOOT` (or query active metrics via `/dashboard/metrics`).
- **Expected JSON Output**:
  ```json
  {
    "transactionId": "SYS-BOOT",
    "hostMac": "00:00:00:00:00:00",
    "state": "VERIFIED",
    "progressPercentage": 100,
    "uiColor": "green",
    "uiIcon": "check",
    "verificationStatus": "MATCH (Score: 100)"
  }
  ```
- **Verification Evidence**: Response latency `< 5 ms` with `uiColor="green"`. Zero client-side computation required (`Rule 10`).

---

### Step 3: Execute Deterministic Attack Scenario (`PORT_SCAN` Demo)
- **Action**: Submit command via `curl -X POST http://localhost:8181/onos/security/demo/PORT_SCAN` with idempotency header `X-Idempotency-Key: DEMO-INSPECT-001`.
- **Expected Execution Output**:
  ```json
  {
    "executionId": "DEMO-PORT_SCAN-20260713",
    "scenarioId": "PORT_SCAN",
    "success": true,
    "durationMs": 14,
    "evidence": {
      "scenarioId": "PORT_SCAN",
      "expectedFlowRulesCount": 2,
      "expectedMetersCount": 0,
      "expectedDashboardColor": "green",
      "expectedAuditRecordCount": 8,
      "verificationScore": 100
    }
  }
  ```

---

### Step 4: Multi-Dimensional Forensic Audit Trail Verification
- **Action**: Query `AuditService` log or `EnforcementRepository` journal for `DEMO-INSPECT-001` or `PORT_SCAN` execution history.
- **Expected Journal Record Output**:
  - `COMMAND_SUBMITTED`: `RunDemoScenarioCommand(scenarioId="PORT_SCAN", operator="INSPECTOR")`
  - `DEMO_STARTED`: `AuditType.DEMO_STARTED` logged by `DemoExecutionEngineImpl`.
  - `NEW -> QUEUED -> INSTALLING -> INSTALLED -> VERIFYING -> VERIFIED`: `ExecutionJournal` sequence confirming exact 6-phase hardware verification loop.
  - `DEMO_COMPLETED`: `AuditType.DEMO_COMPLETED` indicating successful isolation VLAN redirection (`VERIFIED`, score `100`).

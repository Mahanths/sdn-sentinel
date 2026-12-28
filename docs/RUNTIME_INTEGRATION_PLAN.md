# Runtime Integration Plan (Stage 8)

## 1. Objective
To execute Stage 8 (Runtime Integration), which transitions SDN Sentinel from application-level verification (fakes/mocks) to live validation inside a real ONOS controller with Mininet and Open vSwitch (OVS).

> [!CAUTION]
> **Architecture Freeze Directive (`[ARCHITECTURE]`)**
> No new abstractions, patterns, registries, or architectural layers will be introduced. This stage is focused entirely on verifying the existing implementation in a live runtime.

---

## 2. Runtime Rollback Criteria
If any phase fails:
- Stop execution immediately.
- Record evidence in `docs/runtime_evidence.md`.
- Do NOT continue to the next phase.
- Resolve the root cause.
- Restart execution from the failed phase.

---

## 3. Phase 0 — Environment Validation (Highest Priority)
Before building the application, verify that the host environment is healthy and capable of running the deployment.
- Java version (`java -version`)
- Maven version (`mvn -version`)
- Docker service (`docker ps`)
- ONOS container state (`docker ps | grep onos` or `onos localhost summary`)
- Open vSwitch service (`ovs-vsctl show`)
- Mininet installation (`mn --version`)

**Exit Criteria:**
- ✓ All core tools installed and accessible.
- ✓ Expected versions match.
- ✓ Docker and ONOS containers are responsive.
- ✓ Evidence recorded in `runtime_evidence.md`.

## 4. Phase 1 — Build the ONOS Application
Generate the application artifact:
* Execute `mvn clean install` in `onos-security-app`
* Verify `.oar` package is generated
* Verify Bundle metadata is correct

**Exit Criteria:**
- ✓ BUILD SUCCESS.
- ✓ `.oar` and `.jar` artifacts generated.
- ✓ Evidence (checksums) recorded in `runtime_evidence.md`.

## 5. Phase 2 — Deploy into ONOS
Install the bundle:
* Run `onos-app localhost install! target/onos-security-app.oar`
* Activate it: `onos-app localhost activate org.sdnsentinel.security`
* Verify app is **ACTIVE** via `app -a`

**Exit Criteria:**
- ✓ Bundle installed.
- ✓ Bundle ACTIVE.
- ✓ No unresolved bundle dependencies.
- ✓ Bundle visible in `app -a`.
- ✓ Evidence recorded in `runtime_evidence.md`.

## 6. Phase 3 — Verify OSGi Components
Check the OSGi components inside ONOS, specifically verifying satisfied references:
* Run `scr:list` in ONOS CLI
* Verify the following components are **ACTIVE** and all mandatory dependencies (e.g. `FlowRuleService`, `DeviceService`, `Repository`) are **Satisfied**:
  - Coordinator
  - CommandBus
  - Verification Engine
  - Metrics Registry
  - REST Resources
  - Demo Engine

**Exit Criteria:**
- ✓ All required OSGi components ACTIVE.
- ✓ All mandatory references SATISFIED.
- ✓ No activation failures.
- ✓ No unresolved SCR references.
- ✓ Evidence recorded in `runtime_evidence.md`.

## 7. Phase 4 — Verify REST Endpoints
Test endpoints from the running ONOS instance with strict validation:
* `POST /onos/sdnsentinel/command/manual`
* `POST /onos/sdnsentinel/command/demo`
* `POST /onos/sdnsentinel/command/cancel`
Verify: Status code (202), Response body matches JSON DTO, CommandId generated, ExecutionId generated, Audit entry exists.

**Exit Criteria:**
- ✓ HTTP 202/200 status codes.
- ✓ JSON matches expected DTO.
- ✓ CommandId and ExecutionId generated.
- ✓ Audit entries exist.
- ✓ Evidence recorded in `runtime_evidence.md`.

## 8. Phase 5 — Connect to Mininet
Start the known working topology:
* Run `sudo python3 brain/mininet_verification.py`
* Verify discovery inside ONOS: `devices`, `hosts`, `links`

**Exit Criteria:**
- ✓ Mininet topology successfully started.
- ✓ ONOS discovers at least 1 switch and 3 hosts.
- ✓ Topology state recorded.
- ✓ Evidence recorded in `runtime_evidence.md`.

## 9. Phase 6 — Verify Enforcement (End-to-End)
Trigger a manual block through the REST API or dashboard. Verify every architectural layer:
* Manual Request → REST → Authorization → Validation → CommandBus → Coordinator → Scheduler → Executor → DataplaneAdapter → ONOS → OVS → Verification → Repository → Metrics → Dashboard.
* Capture compile time, REST latency, enforcement latency, and verification latency.

**Exit Criteria:**
- ✓ Complete pipeline traces successfully.
- ✓ Flow actively installed in OVS.
- ✓ Ping successfully blocked/restored in Mininet.
- ✓ Dashboard updates accordingly.
- ✓ Evidence recorded in `runtime_evidence.md`.

## 10. Phase 7 — Connect the ML Pipeline
Validate that an ML decision results in actual enforcement.
### Phase 7A
* Python inference → Decision → ExecutionPlan
### Phase 7B
* ExecutionPlan → Coordinator → Hardware

**Exit Criteria:**
- ✓ Simulated attack generated from Mininet.
- ✓ ML model successfully detects anomaly.
- ✓ ExecutionPlan passed to Coordinator.
- ✓ Hardware enforces block.
- ✓ Evidence recorded in `runtime_evidence.md`.

---

## 11. Expected Failure Mapping
| Failure                         | First Investigation            |
| ------------------------------- | ------------------------------ |
| Bundle won't install            | Maven packaging / OAR manifest |
| Bundle INSTALLED but not ACTIVE | OSGi dependencies              |
| REST 404                        | REST registration              |
| REST 500                        | CommandBus / service injection |
| No devices                      | ONOS ↔ Mininet                 |
| Flow missing                    | DataplaneAdapter               |
| Verification mismatch           | Verification Engine            |
| Dashboard stale                 | Repository / Metrics           |

---

## 12. Stage 8 Completion Declaration (Sign-Off)
Stage 8 may only be marked VERIFIED if:

- [ ] All completion gates pass
- [ ] Runtime evidence collected
- [ ] PROJECT_STATUS updated
- [ ] Runtime ledger updated
- [ ] No unresolved runtime defects
- [ ] Architecture remains unchanged
- [ ] Rollback criteria never violated

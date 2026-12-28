# SDN Sentinel Stage 9 Performance Targets

This document defines the quantitative Service Level Agreements (SLAs) for SDN Sentinel. Targets are stratified based on the architectural boundaries of the system, explicitly distinguishing between in-process software operations and asynchronous, hardware-dependent operations.

## Performance Classification
Every benchmark result will be classified using the following scale:

| Result    | Classification      |
| --------- | ------------------- |
| ≤ 20 ms   | Excellent           |
| 21–40 ms  | Very Good           |
| 41–60 ms  | Meets Design Target |
| 61–100 ms | Acceptable (review) |
| >100 ms   | Investigate         |
| >500 ms   | Performance Defect  |

---

## 1. REST API Layer
| Metric               | Design Target | Stretch Target |
| -------------------- | ------------: | -------------: |
| Manual Command API   |   **< 60 ms** |        < 30 ms |
| Cancel Command API   |   **< 40 ms** |        < 20 ms |
| Demo Command API     |   **< 60 ms** |        < 30 ms |
| Dashboard Status API |   **< 40 ms** |        < 20 ms |

## 2. Command Processing
| Metric                 | Design Target |
| ---------------------- | ------------: |
| Command Validation     |   **< 10 ms** |
| Authorization          |   **< 10 ms** |
| Replay Protection      |   **< 15 ms** |
| CommandBus Dispatch    |   **< 15 ms** |
| Coordinator Scheduling |   **< 20 ms** |

## 3. Repository
| Metric             |      Target |
| ------------------ | ----------: |
| Journal Write      | **< 15 ms** |
| Journal Read       | **< 10 ms** |
| Transaction Lookup | **< 10 ms** |

## 4. Dashboard & Metrics
| Metric             |      Target |
| ------------------ | ----------: |
| DTO Generation     | **< 20 ms** |
| JSON Serialization | **< 15 ms** |
| Dashboard Refresh  | **< 60 ms** |
| Counter Update     |  **< 5 ms** |
| Statistics Update  | **< 10 ms** |
| Event Publication  | **< 10 ms** |

## 5. ML Runtime
| Metric                     |      Target |
| -------------------------- | ----------: |
| Feature Extraction         | **< 20 ms** |
| Isolation Forest Inference | **< 20 ms** |
| XGBoost Classification     | **< 20 ms** |
| ExecutionPlan Generation   | **< 20 ms** |
| **Total ML Pipeline**      | **< 60 ms** |

---

## 6. Hardware-Dependent Operations
*Note: Due to asynchronous OpenFlow propagation, controller-to-switch communication, and OVS state synchronization, these operations are not strictly bound to the 60ms software target.*

| Metric                          |       Target |
| ------------------------------- | -----------: |
| Plan Compilation                |  **< 20 ms** |
| Executor Preparation            |  **< 20 ms** |
| FlowRule Construction           |  **< 30 ms** |
| Verification Engine Processing  |  **< 40 ms** |
| Hardware Read-Back Verification | **< 250 ms** |
| **Complete Hardware Enforcement**| **< 500 ms**|
| **Full Verification Pipeline**  | **< 500 ms** |

---

## 7. End-to-End Transaction Targets
### Software SLA
| Subsystem       | Target | Verified By |
| --------------- | ------ | ----------- |
| REST            | <60 ms | PERF-101, 301 |
| Validation      | <60 ms | PERF-201    |
| Authorization   | <60 ms | PERF-201    |
| CommandBus      | <60 ms | PERF-201    |
| Coordinator     | <60 ms | PERF-201    |
| Repository      | <60 ms | PERF-202    |
| Metrics         | <60 ms | PERF-203    |
| Dashboard       | <60 ms | PERF-801    |
| ML Inference    | <60 ms | PERF-701    |

### Runtime SLA
| Subsystem            | Target   | Verified By |
| -------------------- | -------- | ----------- |
| Flow Install         | <500 ms  | PERF-102    |
| Meter Install        | <500 ms  | PERF-102    |
| Verification         | <500 ms  | PERF-102    |
| OVS Readback         | <500 ms  | PERF-102    |
| Rollback Delay       | <600 ms  | PERF-103    |

### Automatic ML Enforcement
```text
Traffic -> Feature Extraction -> Isolation Forest -> XGBoost -> Execution Plan -> Enforcement -> Verification
```
**Target:** **< 800 ms**

---

## 8. Throughput Targets
| Metric                |               Target |
| --------------------- | -------------------: |
| Manual Commands       |  **50 requests/sec** |
| Dashboard Requests    | **100 requests/sec** |
| Verification Requests |           **50/sec** |
| Repository Writes     |          **100/sec** |

## 9. Resource Targets
| Metric       |                  Target |
| ------------ | ----------------------: |
| CPU          | **< 20%** (normal load) |
| Memory       |   **< 512 MB JVM Heap** |
| Thread Count |    **Stable (no leak)** |
| GC Pause     |     **< 10 ms average** |

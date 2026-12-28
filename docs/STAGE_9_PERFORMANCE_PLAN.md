# SDN Sentinel Stage 9 — Performance Characterization (Enterprise Spec)

## Overall Objective
To quantitatively evaluate the runtime performance, scalability, resource utilization, and operational characteristics of SDN Sentinel under realistic workloads without modifying the frozen architecture. 

**The outcome of Stage 9 is a Performance Characterization Report, not an optimization report.**

## Stage 9 Success Dashboard
| Category              | Status |
| --------------------- | ------ |
| Environment           | ✅      |
| Baseline              | ✅      |
| Component Profiling   | ✅      |
| Load Testing          | ✅      |
| Stress Testing        | ✅      |
| Endurance             | ⏳      |
| Scalability           | ⏳      |
| ML Performance        | ⏳      |
| Dashboard Performance | ⏳      |
| Fault Recovery        | ⏳      |
| Final Report          | ⏳      |

> **Architecture Freeze Directive (`[ARCHITECTURE]`)**
> Stage 9 introduces **no architectural changes**. All activities are measurement, benchmarking, profiling, stress testing, and documentation.

> **Performance Framework Freeze Directive (`[FRAMEWORK-LOCKED]`)**
> The Stage 9 Performance Characterization Framework is now frozen.
> No additional benchmark categories, SLA targets, statistical metrics, performance reports, charts, governance rules, acceptance criteria, or benchmarking methodology shall be introduced unless a verified gap is discovered during benchmark execution.
> From this point onward, engineering effort shall prioritize: Benchmark execution, Evidence collection, Root-cause analysis, Report generation, and Baseline establishment rather than expanding the benchmarking framework itself.

---

## Engineering Principles
1. **Measure Before Optimizing:** Never modify code because you think it is slow. Every optimization must be justified by measured evidence.
2. **One Variable at a Time:** If you increase load, do not simultaneously change topology, hardware, or JVM settings.
3. **Repeatability (3x Rule):** Every benchmark must be run at least 3 times. Report the Best, Median, and Worst runs to prevent a single outlier from skewing the baseline.
4. **Clock Synchronization:** Latency measurements must use a consistent monotonic source (e.g., `time.perf_counter()` or `System.nanoTime()`). Never compare wall-clock timestamps across distributed instances.
5. **Versioned Baselines:** Performance baselines must be explicitly versioned (e.g., `v1.0 (Stage 9) -> v1.1 (Stage 10)`). Future regressions are evaluated against a known, locked reference.

## 1. Benchmark Preconditions
Before initiating any benchmark measurement, the environment must be verified sequentially:
`ONOS ACTIVE -> Bundle ACTIVE -> OSGi ACTIVE -> REST ACTIVE -> OVS Connected -> Mininet Connected -> Dashboard Healthy -> No Previous Benchmark Running -> Begin Measurement`

## 2. Benchmark Abort Conditions
Abort the benchmark immediately to prevent collecting invalid data if any of the following occur:
* Controller crashes
* Heap >90% or OutOfMemoryError
* Thread leak detected
* Repository corruption
* Lost OVS or ONOS connection
* GC pause >1 second
* Kernel panic or Docker restart

## 3. Benchmark Acceptance Gates
Every executed benchmark must conclude with a final status of **PASS**, **WARNING**, or **FAIL**.
Example Acceptance Criteria:
* `✓` Success Rate ≥ 99.9%
* `✓` P95 ≤ Design Target
* `✓` No JVM Crash / OSGi Failure / Controller Restart
* `✓` No Memory/Thread Leaks or Queue Overflow
* `✓` Evidence Recorded

## 4. Benchmark Measurement Requirements
In addition to standard latencies (P50, P95, P99), every benchmark report must include:
* **Statistical Confidence:** Sample Count, Variance, Coefficient of Variation (CV), and 95% Confidence Interval.
* **Resource Correlation:** `Latency -> CPU -> Heap -> GC -> Threads -> Queue -> Repository Size` to definitively answer *why* latency changed.

## 5. Reporting Rigor & Confidence Classification
Every performance finding must strictly adhere to the following template to separate measured facts from hypotheses:
```text
Observation: What happened?
Evidence: What benchmark/measurement supports this?
Confidence: [VERIFIED] | [MEASURED] | [CORRELATED] | [HYPOTHESIS]
Impact: What is the operational effect?
Candidate Investigation: What should be evaluated in Stage 10?
```

### Confidence Levels
* **`[VERIFIED]`** — Confirmed through dedicated investigation or stack trace.
* **`[MEASURED]`** — Directly observed from benchmark data.
* **`[CORRELATED]`** — Supported by multiple measurements but not proven as the only cause.
* **`[HYPOTHESIS]`** — Plausible explanation awaiting confirmation.

## 6. Benchmark Environment Fingerprint
At the beginning of every benchmark, record a complete environment fingerprint to ensure perfect reproducibility months later:
`Benchmark ID/Version`, `Git Commit`, `Git Branch`, `OS`, `Kernel`, `Java`, `Maven`, `Docker`, `ONOS`, `OVS`, `Mininet`, `CPU cores`, `RAM`, `Disk`, `JVM Options`, `Controller IP`, `Topology`, `Random Seed`, `Operator`, and `Timestamp`.

## 7. Benchmark Validity & Threats
Every benchmark execution must declare a Validity Status:
* **VALID** — Executed cleanly under controlled conditions.
* **PARTIALLY VALID** — Data collected, but some metrics (e.g., CPU polling) failed.
* **INVALID** — Execution aborted due to environment failure; data discarded.

**Threats to Validity:**
Every report must include a standard disclaimer defining the limits of the methodology (e.g., Small topology, VirtualBox environment, Loopback networking, Synthetic traffic, No WAN latency).

## 8. Definition of Breaking Point
The absolute "Breaking Point" of the system is definitively reached when **ANY** of the following occur:
* Success Rate < 99%
* P95 latency exceeds SLA by >2x
* Controller restart or OSGi component failure
* Queue overflow or Thread exhaustion
* OutOfMemory (OOM) error

## 9. Benchmark Traceability Matrix
| Benchmark | Purpose                   | Deliverable             |
| --------- | ------------------------- | ----------------------- |
| PERF-100s | Baselines & Decomp        | PERFORMANCE_EVIDENCE.md |
| PERF-200s | Component Profiling       | PERFORMANCE_RESULTS.md  |
| PERF-300s | Load testing              | PERFORMANCE_CHARTS.md   |
| PERF-400s | Stress testing            | PERFORMANCE_RESULTS.md  |
| PERF-500s | Endurance                 | PERFORMANCE_RESULTS.md  |
| PERF-600s | Scalability               | PERFORMANCE_RESULTS.md  |
| PERF-700s | ML inference              | PERFORMANCE_RESULTS.md  |
| PERF-800s | Dashboard                 | PERFORMANCE_RESULTS.md  |
| PERF-900s | Fault injection           | PERFORMANCE_RESULTS.md  |

## 10. Benchmark Naming Convention
All benchmarks will be categorized using the following explicit identifiers:
| Range    | Purpose                    |
| -------- | -------------------------- |
| PERF-100 | Environment & Baseline     |
| PERF-200 | Component Profiling        |
| PERF-300 | Load Testing               |
| PERF-400 | Stress Testing             |
| PERF-500 | Endurance Testing          |
| PERF-600 | Scalability Testing        |
| PERF-700 | ML Performance             |
| PERF-800 | Dashboard Performance      |
| PERF-900 | Fault Injection & Recovery |

---

## Stage 9 Readiness Gate
Before executing any benchmark in this plan, the following state must be validated. If any item fails, benchmarking must halt immediately to resolve the root cause.
* [ ] **Runtime Integration:** Stage 8 fully verified
* [ ] **Git Working Tree:** Clean (no uncommitted benchmark-related changes)
* [ ] **ONOS Bundle:** ACTIVE
* [ ] **OSGi Components:** ACTIVE
* [ ] **REST APIs:** Reachable
* [ ] **Mininet:** Running
* [ ] **OVS:** Connected
* [ ] **ML Model:** Loaded (if executing Phase 8)
* [ ] **Dashboard:** Healthy
* [ ] **Evidence Ledger:** Initialized

---

## Benchmark Execution Standard
Every benchmark must adhere to the following execution standard:
1. **Benchmark ID Assignment:** Use explicit IDs (e.g., `PERF-001 REST Baseline`).
2. **Warm-up Phase:** Execute unmeasured warm-up requests (e.g., 20 requests) to eliminate JVM JIT compilation effects.
3. **Measurement Phase:** Execute the recorded load (e.g., 200 requests).
4. **Statistical Reporting:** Do not just report averages. All latency must report: `Minimum`, `Average`, `Median`, `95th Percentile`, `99th Percentile`, `Maximum`, and `Standard Deviation`.
5. **Success Criteria:** Explicitly state the target and the outcome (e.g., `Target: <60ms`, `Result: 42ms`, `Status: PASS`).

---

## Stage 9 Milestones & Phases

### Milestone A — Baseline Characterization
*Goal: Understand current performance using the PERF-100 series benchmarks.*
*   **Phase 1 — Environment Validation:** Establish hardware, software, JVM, and network specs.
*   **Phase 2 — Baseline Benchmark:** No load. Measure latency for a single transaction. Crucially, separate latency into: `Application Time + Controller Time + Switch Time`.
*   **Phase 3 — Micro Benchmarking:** Isolate and profile every subsystem (REST, CommandBus, Coordinator, Executor, Repository, Verification).

### Milestone B — Load & Scalability
*Goal: Understand system limits using the PERF-200 and PERF-300 series benchmarks.*
*   **Phase 4 — Load Testing (PERF-301 Series):** Increment load non-linearly using a strict soak progression. Each step must be held for **5 minutes** to avoid measuring bursts. 
    *   Progression: `1 -> 5 -> 10 -> 20 -> 30 -> 40 -> 50 -> 75 -> 100 -> 150 -> 200 req/sec`
    *   **Exit Criteria per Step:** 0 crashes, No JVM errors, P95 recorded, Memory/CPU recorded, Queue stats recorded, Evidence saved.
*   **Phase 5 — Stress Testing (Breaking Point):** Staged progression to find the operating limit: `200 -> 250 -> 300 -> 350 -> 400 -> 450 -> 500`. 
    *   **Stop Criteria:** Stop immediately upon: request failures, JVM instability, queue saturation, heap exhaustion, OSGi component failures, controller restart, or persistent verification failures.
    *   **Required Metrics:** Correlate latency with CPU %, Heap MB, GC count, GC pause, and Thread count.
*   **Phase 6 — Endurance Testing:** Run continuous load (30m, 1h, 3h, 6h). Monitor Heap Growth, Thread Growth, Repository Growth, and GC Frequency for leaks.
*   **Phase 7 — Scalability Testing:** Expand Mininet topology progressively (Switches: 1->2->5->10->25 | Hosts: 3->10->25->50->100). Measure latency curve linearity.
*   **Phase 8 — ML Performance Profiling:** Profile the ML enforcement path and model inference overhead.
*   **Phase 9 — Dashboard Performance:** Profile UI latency under massive queue depths.
*   **Phase 10 — Resource Profiling:** Deep dive into ONOS memory allocation and Thread dump analysis.
*   **Phase 11 — Fault Injection and Recovery:** Test system resilience under forced component failures.
*   **Phase 12 — Final Performance Report:** Consolidate all evidence, charts, and baseline regressions into the formal Stage 9 enterprise report.

---

## Performance Regression Policy
Future builds will be evaluated against these baselines using the following strict tolerances:
*   **Allowed:** ≤10% degradation
*   **Warning:** 10–20% degradation
*   **Failure:** >20% degradation

---

## Stage 9 Deliverables
By the end of Stage 9, the repository must contain:
1. `docs/PERFORMANCE_ENVIRONMENT.md`
2. `docs/PERFORMANCE_BASELINE.md`
3. `docs/PERFORMANCE_TARGETS.md`
4. `docs/PERFORMANCE_EVIDENCE.md`
5. `docs/PERFORMANCE_RESULTS.md`
6. `docs/PERFORMANCE_CHARTS.md` *(Latency/CPU/Memory/Throughput graphs)*
7. `docs/PERFORMANCE_REGRESSION.md` *(Baseline vs Current tracking)*
8. `docs/PERFORMANCE_RECOMMENDATIONS.md`
9. `docs/PERFORMANCE_REPORT.md`

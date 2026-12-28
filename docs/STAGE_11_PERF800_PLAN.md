# Phase 11 (PERF-800) Verification Pipeline Instrumentation Plan

This document represents the **frozen design** for the End-to-End timing instrumentation strategy designed to pinpoint latency bottlenecks and seamlessly support Phase 12 (ML Validation).

## Strict Guiding Rule
**NO SEMANTIC CHANGES.** This phase is strictly for measurement. We will NOT modify verification logic, retry counts, timeouts, FlowRuleService interactions, or enforcement semantics. All instrumentation will be completely passive.

---

## Proposed Architecture

### 1. Telemetry Separation (`TimingRecorder`)
All timing operations will be encapsulated behind a dedicated `TimingRecorder` utility class (e.g., `TimingRecorder.markVerificationComplete(context)`). This keeps business logic clean and allows telemetry to be disabled without touching pipeline code.

### 2. High-Resolution Timing Data Structure (`TransactionTimingMetrics`)
An immutable DTO model capturing exact `System.nanoTime()` timestamps, converted to milliseconds at the presentation boundary. Built incrementally during execution, it becomes strictly immutable upon completion.

**Core Identifiers & Context:**
* `telemetryVersion`: 1 (for future-proofing)
* `executionId`, `transactionId`, `correlationId`
* `host` (MAC address), `threadName`, `queueLengthWhenEntered`
* `outcome`: Enum (`SUCCESS`, `VERIFICATION_FAILED`, `ROLLBACK`, `TIMEOUT`, `CANCELLED`)

**Granular Pipeline Timestamps (nanoseconds):**
* `restReceivedAt`, `dtoValidatedAt`, `commandCreatedAt`
* `lockWaitBeginAt`, `lockAcquiredAt`
* `transactionCreatedAt`, `policyEvaluationBeginAt`, `executionPlanBeginAt`
* `flowBuildBeginAt`, `flowSubmissionBeginAt`, `flowSubmissionCompleteAt`
* `verificationBeginAt`, `verificationCompleteAt`
* `rollbackBeginAt`, `rollbackCompleteAt`
* `cleanupBeginAt`, `cleanupCompleteAt`
* `failureAt` (if exception occurs)

**Retry Metrics:**
* `verificationRetryCount`, `List<Long> retryDurationsNs`

**Phase 12 (ML) Forward Compatibility Fields (Null initially):**
* `featureExtractionNs`, `anomalyDetectionNs`, `classificationNs`, `trustEvaluationNs`
* `anomalyScore`, `classification`, `confidence`, `trustBefore`, `trustAfter`, `trustDelta`
* `selectedPolicy`, `enforcementDecision`, `modelVersion`, `featureVectorHash`

### 3. Pipeline Instrumentation Locations
* **REST/Command Initialization:** `EnforcementCommandResource.java`
* **Queue & Lock Management:** `EnforcementCommandBusImpl.java`
* **Policy & Flow Installation:** `EnforcementServiceImpl.java`
* **Verification & Retries:** `VerificationServiceImpl.java`

### 4. Rolling Statistics Aggregation & History
**Target:** `EnforcementMetricsRegistryImpl.java`
* **Toggle:** Configurable via `performance.instrumentation.enabled=true`.
* **Transaction History:** A `ConcurrentLinkedDeque<TransactionTimingMetrics>` capped at 1000 items.
* **Lazy Statistics:** Aggregate statistics (Average, Median, StdDev, Variance, P95, P99, Max) are computed *only* when the `/statistics` endpoint is queried to eliminate per-transaction overhead.

### 5. Performance REST Endpoints
**Target:** `PerformanceWebResource.java`
* `GET /api/v1/performance/latest`
* `GET /api/v1/performance/history?limit=100`
* `GET /api/v1/performance/statistics`
* `GET /api/v1/performance/export` (Returns CSV/JSON array for offline Jupyter/pandas analysis)

---

## Phase 11 Acceptance Criteria
1. Telemetry does not alter enforcement behavior.
2. Overhead remains negligible (<1–2% under load).
3. All successful and failed transactions are recorded.
4. Lock wait, execution, verification, rollback, and cleanup times are measurable independently.
5. History retention and REST endpoints function correctly.
6. Existing tests pass.
7. PERF-700 benchmarks can be rerun with detailed timing breakdowns.

# Phase 10 (PERF-700): Real-World Mixed-State Operational Profiling

This phase evaluates the SDN Sentinel pipeline's behavior under realistic, chaotic operating conditions. Rather than a pristine load test, PERF-700 focuses on operational correctness, race conditions, and controller stability during concurrent, mixed-state transitions.

## Proposed Strategy

Based on our design discussions, the PERF-700 benchmarking suite will be standardized on the **3 Switches / 4 Hosts (Tree)** topology. This topology provides sufficient multi-switch OpenFlow propagation complexity while maintaining human-readable flow tables for debugging.

### Background Traffic Progression
1. **Stage A (Correctness):** Continuous ICMP (`ping` between host pairs). Provides immediate visibility into state transitions (packet loss indicates `TOTAL_ISOLATION`; replies indicate `ALLOW_NORMAL`).
2. **Stage B (Performance):** UDP/TCP `iperf`. Validates throughput, rate-limiting (`RATE_LIMIT_MEDIUM`), and meter behavior under sustained bandwidth saturation.

### `benchmark_perf700.py` Architecture
The new benchmark script, `benchmark_perf700.py`, will incorporate the following enterprise-grade features:

#### 1. Configurable Targeting Modes
* `--mode=roundrobin`: Deterministic, even distribution across all hosts.
* `--mode=random`: Uniform random selection.
* `--mode=weighted`: Simulates "hot" hosts (e.g., Host1 gets 40% of traffic, Host2 gets 30%, etc.).

#### 2. Realistic Enforcement Distribution
Instead of equal probability, action profiles will map to a realistic operational distribution:
* `ALLOW_NORMAL` (50%)
* `RATE_LIMIT_MEDIUM` (20%)
* `TOTAL_ISOLATION` (20%)
* `EMERGENCY_BLOCK` (10%)

#### 3. Continuous and Final Invariant Verification
The script will integrate with ONOS REST APIs (or invoke `ovs-ofctl` via subprocess) to automatically verify system invariants:
* **Mid-Test Audits:** Periodically checks ONOS flow counts and meter states to catch repository drift during execution.
* **Final Cleanup Verification:** After returning all hosts to `ALLOW_NORMAL`, automatically asserts:
  * Zero DROP rules remain in OVS.
  * Zero Sentinel meters remain in OVS.
  * ONOS flow tables match OVS flow tables.
  * No transactions are stuck in `PENDING` or `NEW`.

## Execution Status
* **Baseline Created:** Yes (PERF-601 Tagged)
* **Benchmark Developed:** `benchmark_perf700.py` created with `random`, `roundrobin`, `weighted`, and `sync` modes.
* **Initial Run Findings:** 
  - The chaos test exposed a verification race condition (`READBACK_VERIFICATION_MISMATCH`) caused by rapid, overlapping transactions for the exact same MAC address.
  - The REST API correctly processes requests asynchronously, immediately returning HTTP `202 Accepted`.
  - Because of this asynchronous design, the Python `--mode sync` was unable to serialize transactions at the controller level; it only serialized the HTTP dispatch.
  - **Conclusion:** The controller's internal safety mechanisms are working (they catch the collision and abort safely), but the lack of transaction queueing causes excessive aborts under heavy single-host concurrency.

To resolve the concurrency bottleneck without placing a global lock on the controller, we will implement a **Per-MAC Transaction Scheduler** at the `EnforcementCommandBusImpl` layer. Crucially, to preserve the system's synchronous API contract (which the Stage 5/6 acceptance tests enforce), this scheduler will block the calling thread rather than delegating to an asynchronous thread pool.

### Proposed Changes
**Target File:** `EnforcementCommandBusImpl.java`

1. **State Management:**
   - Introduce `ConcurrentHashMap<String, Lock> macLocks` to hold `ReentrantLock` instances per host.

2. **Scheduling Logic (`dispatchContext`):**
   - When a context arrives, extract the MAC address and retrieve its specific lock using `computeIfAbsent` and a fair `ReentrantLock`.
   - Acquire the lock (`lock.lock()`), forcing any concurrent threads targeting the exact same MAC to queue natively at the OS thread-scheduler level.
   - Execute `enforcementService.executeContext(context)` inside the `try` block.
   - Release the lock in the `finally` block.

**Conclusion:** This ensures that only one transaction per host enters the `EnforcementServiceImpl` pipeline at any given time, eliminating verification collisions, while perfectly preserving the existing synchronous `dispatch()` contract that the integration tests rely on.

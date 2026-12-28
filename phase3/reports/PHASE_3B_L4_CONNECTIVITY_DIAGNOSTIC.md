# Phase 3B L4 Connectivity Diagnostic

## 1. Network Configuration
*   **h1 IP:** 10.0.0.1 (PID: 6771)
*   **h3 IP:** 10.0.0.3 (PID: 6776)
*   **Mininet Path:** `s1` is configured correctly. The management interface (`ens33`) remains completely separate from the OVS dataplane, preserving the critical architectural invariant.

## 2. Connectivity Test Results
*   **ICMP (ping):** 100% packet loss from `h1` to `h3`.
*   **TCP/80 Check:** HTTP server is successfully bound to `0.0.0.0:80` on `h3` (PID 24099).
*   **TCP (nc):** Connection timed out.
*   **HTTP (curl):** Timeout reached after 3000ms.

## 3. Root Cause Analysis
The diagnostic explicitly reveals an OVS flow rule that is dropping all traffic from `h1`:

```text
cookie=0xb10000c9c41369, duration=2425.345s, table=0, n_packets=250196, n_bytes=12610164, send_flow_rem priority=40000,dl_src=00:00:00:00:00:01 actions=drop
```

**Root Cause:** Approximately 40 minutes ago (flow duration: 2425s), during an earlier calibration run, the ML pipeline detected the simulated volumetric attack from `h1`. The telemetry service successfully alerted ONOS, and the security enforcement application applied a permanent Mac-based block (`actions=drop`) for `h1` (`00:00:00:00:00:01`). 

Because this flow rule persists on `s1`, absolutely all packets (ICMP, TCP, HTTP) leaving `h1` are immediately dropped by the switch before they can ever reach `h3`. This explains why the HTTP generator worked perfectly in theory but failed completely on the wire.

## 4. Fix Required
We must remove the stale enforcement flow from `s1` so `h1` can communicate again.

## 5. Security Gate Status
**GATE B — MORE DATA REQUIRED**
The root cause has been identified as a valid security block, rather than a failure of the network or the HTTP generator script. We must clear the block and perform the 10 PPS validation test before proceeding.

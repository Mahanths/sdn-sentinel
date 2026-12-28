# Phase 3B L4 HTTP Validation

## 1. Experiment Details
*   **Objective:** Generate and measure genuine legitimate HTTP traffic at requested rates of 10, 25, 50, and 100 PPS using a multi-threaded Python generator.
*   **Generator:** Custom asynchronous Python HTTP script using `concurrent.futures.ThreadPoolExecutor`.
*   **Server:** Built-in Python `http.server` running on `h3` (10.0.0.3).
*   **Metrics Captured:** `target_pps`, `duration_seconds`, `requests_attempted`, `requests_completed`, `requests_failed`, `achieved_pps`.

## 2. Server Health Check
*Pending user execution.*

## 3. Legitimate Baseline (L4_HTTP)
*Pending user execution.*

## 4. Legitimate vs Attack Envelopes
*Pending user execution.*

## 5. Security Gate
*Pending user execution.*

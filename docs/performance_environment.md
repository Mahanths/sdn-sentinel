# SDN Sentinel — Performance Environment Validation

This document establishes the absolute benchmark environment for Stage 9. No benchmark numbers are valid without corresponding to the hardware, software, and topological state defined here.

## 1. Hardware Baseline
*(To be completed via local system probes)*
*   **CPU Model:** `[PENDING LOCAL PROBE]`
*   **CPU Cores/Threads:** `[PENDING LOCAL PROBE]`
*   **CPU Frequency:** `[PENDING LOCAL PROBE]`
*   **RAM Installed:** `[PENDING LOCAL PROBE]`
*   **RAM Available:** `[PENDING LOCAL PROBE]`
*   **Disk Subsystem:** `[PENDING LOCAL PROBE]`

## 2. Software Baseline
*   **Operating System:** Ubuntu 22.04 LTS (Assumed VirtualBox Host)
*   **Java Version:** OpenJDK 17.0.19
*   **Maven Version:** Apache Maven 3.8.7
*   **Docker Version:** Latest (via system package)
*   **ONOS Version:** `onosproject/onos:2.7-latest`
*   **Open vSwitch (OVS):** Version 2.17.x / 3.x (ID: 7de94b70-95f1-4432-beb0-16565a5d8445)
*   **Mininet Version:** 2.3.0

## 3. JVM Baseline (ONOS Container)
*   **Heap Allocation:** `[DEFAULT ONOS: 2GB]`
*   **Garbage Collector:** `[DEFAULT ONOS: G1GC]`
*   **VM Arguments:** `[PENDING Karaf Dump]`
*   **Thread Limits:** `[PENDING Karaf Dump]`

## 4. Network Baseline
*   **Controller IP:** 127.0.0.1 (tcp:127.0.0.1:6653 connected: true)
*   **Topology:** Mininet Default Tree (1 Switch, 2 Hosts)
*   **Network Interface:** Virtual Loopback / Bridge

---
**Verified By:** _________________________
**Date:** 2026-07-14

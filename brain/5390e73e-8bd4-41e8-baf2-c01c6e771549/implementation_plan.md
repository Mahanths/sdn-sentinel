# Real-Device L4 Volumetric Calibration & Integration Plan

The Volumetric engine currently relies on hardcoded `PLACEHOLDER_ONLY` thresholds (e.g., triggering a `UDP_FLOOD` at a mere 50 packets-per-second), which generates false positives for real devices. This plan outlines the final calibration phase using your live device, followed immediately by complexity reduction.

## Open Questions
- To establish a true legitimate baseline, are you able to run a network speed test (e.g., fast.com or speedtest.net) on your connected phone/laptop during the calibration window?

## Proposed Changes

### 1. Live Traffic Baseline Measurement (Real Device)
We will measure the peak packets-per-second (PPS) and bytes-per-second (BPS) for your real device during heavy legitimate use (a speedtest or 4K video stream).

- I will monitor the `logs/backend.log` and the `phase3/results/volumetric_observations.jsonl` output while you generate heavy traffic.
- We will record the absolute peak values for UDP, TCP, and SYN packets that your device legitimately uses.

### 2. Update Volumetric Thresholds

#### [MODIFY] [volumetric_detector.py](file:///home/mahanth-s/sdnproject/brain/volumetric_detector.py)
We will replace the artificial placeholder thresholds in `VolumetricThresholds` with mathematically sound limits derived from your device's baseline (e.g., setting the limit to 1.5x or 2.0x of the peak legitimate rate).

- Rename variables: `PLACEHOLDER_ONLY_FIXED_SYN_PPS` → `FIXED_SYN_PPS`, etc.
- Set `UDP_PPS` and `UDP_BPS` to realistic volumetric flooding thresholds (e.g., > 10,000 PPS).
- Set `FIXED_SYN_PPS` to a realistic connection burst limit.

### 3. Complexity Reduction (Phase 4 Entry)
Once calibration is mathematically proven, we will consolidate the project to prepare for the final Integration Phase, stripping away diagnostic bloat.

#### [DELETE] Diagnostic Shell Scripts
We will safely delete the temporary diagnostic scripts in `phase3/scripts/` that were used during the Mininet triage phases (e.g., `diagnose_ovs_packet_level.sh`, `diagnose_tcp_root_cause.sh`, `diagnose_dataplane.sh`). These are no longer needed now that the Python Orchestrator and the real-device physical topology are fully functional.

## Verification Plan
### Manual Verification
1. I will ask you to run a heavy network workload (like a speedtest) on the connected real device.
2. I will verify that the new calibrated thresholds do **not** flag the legitimate heavy traffic as an attack (zero false positives).
3. The project directory will be streamlined, marking the definitive transition out of the diagnostic phase and into steady-state enforcement integration.

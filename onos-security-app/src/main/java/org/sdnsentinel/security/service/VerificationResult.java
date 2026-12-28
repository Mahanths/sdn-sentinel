package org.sdnsentinel.security.service;

import java.io.Serializable;
import java.util.Objects;

/**
 * Composite hierarchical verification result (`Refinement 1` & `Refinement 10`).
 * Aggregates individual evidence (`VerificationEvidence`) from all 6 sequential verifiers into a single,
 * deterministic source of truth for the dashboard and audit logs.
 */
public final class VerificationResult implements Serializable {

    private static final long serialVersionUID = 1L;

    private final VerificationConfidence overallStatus;
    private final int overallScore;
    private final VerificationEvidence deviceResult;
    private final VerificationEvidence flowResult;
    private final VerificationEvidence meterResult;
    private final VerificationEvidence policyResult;
    private final VerificationEvidence consistencyResult;
    private final VerificationEvidence driftResult;
    private final long totalDurationMs;
    private final long timestamp;

    public VerificationResult(VerificationConfidence overallStatus,
                              int overallScore,
                              VerificationEvidence deviceResult,
                              VerificationEvidence flowResult,
                              VerificationEvidence meterResult,
                              VerificationEvidence policyResult,
                              VerificationEvidence consistencyResult,
                              VerificationEvidence driftResult,
                              long totalDurationMs,
                              long timestamp) {
        this.overallStatus = Objects.requireNonNull(overallStatus, "overallStatus cannot be null");
        this.overallScore = overallScore;
        this.deviceResult = deviceResult != null ? deviceResult : VerificationEvidence.of("DeviceVerifier", VerificationConfidence.UNKNOWN, "Not checked", 0, "");
        this.flowResult = flowResult != null ? flowResult : VerificationEvidence.of("FlowVerifier", VerificationConfidence.UNKNOWN, "Not checked", 0, "");
        this.meterResult = meterResult != null ? meterResult : VerificationEvidence.of("MeterVerifier", VerificationConfidence.UNKNOWN, "Not checked", 0, "");
        this.policyResult = policyResult != null ? policyResult : VerificationEvidence.of("PolicyVerifier", VerificationConfidence.UNKNOWN, "Not checked", 0, "");
        this.consistencyResult = consistencyResult != null ? consistencyResult : VerificationEvidence.of("ConsistencyVerifier", VerificationConfidence.UNKNOWN, "Not checked", 0, "");
        this.driftResult = driftResult != null ? driftResult : VerificationEvidence.of("DriftVerifier", VerificationConfidence.UNKNOWN, "Not checked", 0, "");
        this.totalDurationMs = Math.max(0, totalDurationMs);
        this.timestamp = timestamp > 0 ? timestamp : System.currentTimeMillis();
    }

    public static VerificationResult composite(VerificationEvidence deviceResult,
                                               VerificationEvidence flowResult,
                                               VerificationEvidence meterResult,
                                               VerificationEvidence policyResult,
                                               VerificationEvidence consistencyResult,
                                               VerificationEvidence driftResult,
                                               long totalDurationMs) {
        // Derive overall confidence by checking hard failures first or lowest score
        VerificationConfidence overall = VerificationConfidence.MATCH;
        VerificationEvidence[] evidences = new VerificationEvidence[]{deviceResult, flowResult, meterResult, policyResult, consistencyResult, driftResult};
        int minScore = 100;

        for (VerificationEvidence ev : evidences) {
            if (ev != null) {
                if (ev.isHardFailure()) {
                    overall = ev.getStatus();
                    minScore = Math.min(minScore, ev.getScore());
                    break;
                }
                if (ev.getScore() < minScore) {
                    minScore = ev.getScore();
                    overall = ev.getStatus();
                }
            }
        }

        return new VerificationResult(overall, minScore, deviceResult, flowResult, meterResult, policyResult, consistencyResult, driftResult, totalDurationMs, System.currentTimeMillis());
    }

    public static VerificationResult success(long durationMs) {
        return composite(
                VerificationEvidence.match("DeviceVerifier", durationMs / 6, "Reachable"),
                VerificationEvidence.match("FlowVerifier", durationMs / 6, "Flows match"),
                VerificationEvidence.match("MeterVerifier", durationMs / 6, "Meters match"),
                VerificationEvidence.match("PolicyVerifier", durationMs / 6, "Policy matches"),
                VerificationEvidence.match("ConsistencyVerifier", durationMs / 6, "Consistent"),
                VerificationEvidence.match("DriftVerifier", durationMs / 6, "No drift"),
                durationMs
        );
    }

    public static VerificationResult hardFailure(VerificationConfidence status, String verifierName, String reason, long durationMs) {
        VerificationEvidence failedEv = VerificationEvidence.failure(verifierName, status, reason, durationMs, reason);
        VerificationEvidence device = verifierName.equals("DeviceVerifier") ? failedEv : VerificationEvidence.of("DeviceVerifier", status, reason, durationMs, "");
        return new VerificationResult(status, status.getScore(), device, null, null, null, null, null, durationMs, System.currentTimeMillis());
    }

    public VerificationConfidence getOverallStatus() { return overallStatus; }
    public int getOverallScore() { return overallScore; }
    public VerificationEvidence getDeviceResult() { return deviceResult; }
    public VerificationEvidence getFlowResult() { return flowResult; }
    public VerificationEvidence getMeterResult() { return meterResult; }
    public VerificationEvidence getPolicyResult() { return policyResult; }
    public VerificationEvidence getConsistencyResult() { return consistencyResult; }
    public VerificationEvidence getDriftResult() { return driftResult; }
    public long getTotalDurationMs() { return totalDurationMs; }
    public long getTimestamp() { return timestamp; }

    public boolean isPassing() {
        return overallStatus.isPassing();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        VerificationResult that = (VerificationResult) o;
        return overallScore == that.overallScore &&
                totalDurationMs == that.totalDurationMs &&
                overallStatus == that.overallStatus &&
                deviceResult.equals(that.deviceResult) &&
                flowResult.equals(that.flowResult) &&
                meterResult.equals(that.meterResult) &&
                policyResult.equals(that.policyResult) &&
                consistencyResult.equals(that.consistencyResult) &&
                driftResult.equals(that.driftResult);
    }

    @Override
    public int hashCode() {
        return Objects.hash(overallStatus, overallScore, deviceResult, flowResult, meterResult, policyResult, consistencyResult, driftResult, totalDurationMs);
    }

    @Override
    public String toString() {
        return String.format("VerificationResult{Overall=%s (%d), dev=%s, flow=%s, meter=%s, pol=%s, cons=%s, drift=%s in %d ms}",
                overallStatus, overallScore, deviceResult.getStatus(), flowResult.getStatus(), meterResult.getStatus(),
                policyResult.getStatus(), consistencyResult.getStatus(), driftResult.getStatus(), totalDurationMs);
    }
}

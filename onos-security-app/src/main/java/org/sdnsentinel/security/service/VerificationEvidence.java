package org.sdnsentinel.security.service;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable verification sub-result (`Refinement 1`).
 * Produced by individual verifiers (`FlowVerifier`, `MeterVerifier`, `DeviceVerifier`, `PolicyVerifier`,
 * `ConsistencyVerifier`, `DriftVerifier`) and aggregated inside {@link VerificationResult}.
 */
public final class VerificationEvidence implements Serializable {

    private static final long serialVersionUID = 1L;

    private final String verifierName;
    private final VerificationConfidence status;
    private final int score; // Derived directly from status (Refinement 6)
    private final String reason;
    private final long durationMs;
    private final String details;

    public VerificationEvidence(String verifierName,
                                VerificationConfidence status,
                                String reason,
                                long durationMs,
                                String details) {
        this.verifierName = Objects.requireNonNull(verifierName, "verifierName cannot be null");
        this.status = Objects.requireNonNull(status, "status cannot be null");
        this.score = status.getScore();
        this.reason = reason != null ? reason : "";
        this.durationMs = Math.max(0, durationMs);
        this.details = details != null ? details : "";
    }

    public static VerificationEvidence of(String verifierName,
                                          VerificationConfidence status,
                                          String reason,
                                          long durationMs,
                                          String details) {
        return new VerificationEvidence(verifierName, status, reason, durationMs, details);
    }

    public static VerificationEvidence match(String verifierName, long durationMs, String details) {
        return new VerificationEvidence(verifierName, VerificationConfidence.MATCH, "Hardware state verified exact match", durationMs, details);
    }

    public static VerificationEvidence failure(String verifierName, VerificationConfidence status, String reason, long durationMs, String details) {
        return new VerificationEvidence(verifierName, status, reason, durationMs, details);
    }

    public String getVerifierName() { return verifierName; }
    public VerificationConfidence getStatus() { return status; }
    public int getScore() { return score; }
    public String getReason() { return reason; }
    public long getDurationMs() { return durationMs; }
    public String getDetails() { return details; }

    public boolean isPassing() {
        return status.isPassing();
    }

    public boolean isHardFailure() {
        return status.isHardFailure();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        VerificationEvidence that = (VerificationEvidence) o;
        return score == that.score &&
                durationMs == that.durationMs &&
                verifierName.equals(that.verifierName) &&
                status == that.status &&
                reason.equals(that.reason) &&
                details.equals(that.details);
    }

    @Override
    public int hashCode() {
        return Objects.hash(verifierName, status, score, reason, durationMs, details);
    }

    @Override
    public String toString() {
        return String.format("%s: %s (%d) [%d ms] - %s", verifierName, status, score, durationMs, reason);
    }
}

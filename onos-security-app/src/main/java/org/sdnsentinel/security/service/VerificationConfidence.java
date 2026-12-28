package org.sdnsentinel.security.service;

/**
 * Centralized 7-tier confidence status model for Stage 5+ Hardware Verification (`Refinement 6`).
 * Avoids scattered numeric scoring and provides deterministic status classification across all verifiers.
 */
public enum VerificationConfidence {

    /**
     * Hardware data plane state exactly matches desired policy plan.
     */
    MATCH(100),

    /**
     * Core rules active, but non-blocking attributes differ slightly.
     */
    PARTIAL_MATCH(80),

    /**
     * Subsystem latency high or QoS meter approximation active.
     */
    WARNING(60),

    /**
     * Hardware read-back timed out or adapter unmounted.
     */
    UNKNOWN(40),

    /**
     * Target switch hardware (DeviceId) is offline or disconnected (`Refinement 7` hard failure).
     */
    UNREACHABLE(20),

    /**
     * Unauthorized rules exist or required rules are missing/modified.
     */
    DRIFT(10),

    /**
     * Hardware explicitly rejected or dropped policy enforcement.
     */
    FAIL(0);

    private final int score;

    VerificationConfidence(int score) {
        this.score = score;
    }

    /**
     * Returns the standardized confidence score (0 to 100) for this classification.
     */
    public int getScore() {
        return score;
    }

    /**
     * Returns true if the verification classification indicates successful or acceptable hardware enforcement.
     */
    public boolean isPassing() {
        return this == MATCH || this == PARTIAL_MATCH || this == WARNING;
    }

    /**
     * Returns true if the verification classification represents a critical hard failure where sequential
     * checking must immediately halt (`Refinement 7`).
     */
    public boolean isHardFailure() {
        return this == UNREACHABLE || this == FAIL || this == DRIFT;
    }
}

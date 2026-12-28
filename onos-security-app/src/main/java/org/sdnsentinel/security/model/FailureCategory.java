package org.sdnsentinel.security.model;

/**
 * Typed classification of enforcement execution, verification, admission, and lifecycle failures.
 * Drives deterministic retryability decisions in {@link org.sdnsentinel.security.service.EnforcementCommandBus}
 * without fragile substring matching on human-readable failure descriptions.
 */
public enum FailureCategory {
    TRANSIENT_DEVICE(true),
    TRANSIENT_VERIFICATION(true),
    TRANSIENT_EXECUTION(true),
    TRANSIENT_TIMEOUT(true),
    TRANSIENT_SERVICE_UNAVAILABLE(true),
    PERMANENT_VALIDATION(false),
    PERMANENT_AUTHORIZATION(false),
    PERMANENT_PROTECTED_ASSET(false),
    PERMANENT_CHECKSUM_OR_REPLAY(false),
    ABSENT_OFFLINE(false),
    CANCELLED(false);

    private final boolean retryable;

    FailureCategory(boolean retryable) {
        this.retryable = retryable;
    }

    /**
     * Returns true iff this failure category represents a transient infrastructure/verification condition
     * eligible for bounded automatic retry.
     */
    public boolean isRetryable() {
        return retryable;
    }
}


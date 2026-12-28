package org.sdnsentinel.security.model.telemetry;

/**
 * Phase 11: End-to-End Pipeline Telemetry.
 * Defines the final outcome of a tracked enforcement transaction.
 */
public enum TransactionOutcome {
    SUCCESS,
    VERIFICATION_FAILED,
    ROLLBACK,
    TIMEOUT,
    CANCELLED,
    LOCK_TIMEOUT,
    EXECUTION_FAILED
}

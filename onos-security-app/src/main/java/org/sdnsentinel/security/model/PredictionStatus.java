package org.sdnsentinel.security.model;

/**
 * Represents the lifecycle state of an ML prediction received from telemetry.
 */
public enum PredictionStatus {
    RECEIVED,
    VALIDATED,
    REJECTED,
    PROCESSED,
    TRUST_UPDATED,
    POLICY_APPLIED,
    ENFORCED,
    FAILED,
    ENFORCEMENT_FAILED,
    DUPLICATE,
    TIMED_OUT,
    IN_PROGRESS,
    APPLIED,
    CONFLICT_IN_PROGRESS,
    CONFLICT_APPLIED,
    CONFLICT_REJECTED,
    CONFLICT_SEQUENCE,
    SERVICE_UNAVAILABLE
}

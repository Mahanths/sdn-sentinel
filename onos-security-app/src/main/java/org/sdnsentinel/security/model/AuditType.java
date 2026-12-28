package org.sdnsentinel.security.model;

/**
 * Audit classification categories for operator commands and API invocations (`Refinement 4`).
 * Persisted in the {@link EnforcementRepository} via {@link CommandAuditRecord}.
 */
public enum AuditType {
    /**
     * Operator submitted a manual enforcement command (`POST /enforce/manual`).
     */
    MANUAL_REQUEST,

    /**
     * Operator started a deterministic demonstration scenario (`POST /enforce/demo/{scenario}`).
     */
    DEMO_STARTED,

    /**
     * Demonstration scenario reached verification completion.
     */
    DEMO_COMPLETED,

    /**
     * Operator cancelled an in-flight pre-install transaction (`POST /enforce/cancel/{id}`).
     */
    TRANSACTION_CANCELLED,

    /**
     * Command failed command/schema/host validation checks.
     */
    VALIDATION_FAILED,

    /**
     * Command failed operator/ticket/reason authorization checks.
     */
    AUTHORIZATION_FAILED,

    /**
     * Autonomous policy engine push dispatched without creating a manual override lock.
     */
    AUTONOMOUS_ENFORCEMENT,

    /**
     * Operator explicitly released an active manual enforcement override.
     */
    MANUAL_OVERRIDE_RELEASED
}

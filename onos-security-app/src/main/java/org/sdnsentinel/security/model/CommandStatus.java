package org.sdnsentinel.security.model;

/**
 * Lifecycle states of an operator or automated command inside the EnforcementCommandBus (`Rule 3` & `v6.0 Directive`).
 * Maps directly to transaction lifecycle states when dispatched.
 */
public enum CommandStatus {
    /**
     * HTTP request parsed and assigned Command ID.
     */
    RECEIVED,

    /**
     * Passed AuthorizationValidator and CommandValidator checks.
     */
    VALIDATED,

    /**
     * Failed validation or authorization.
     */
    REJECTED,

    /**
     * Handed off to EnforcementCommandBus queue.
     */
    QUEUED,

    /**
     * Converted to EnforcementTransactionRecord and sent to Coordinator Spoke.
     */
    DISPATCHED,

    /**
     * Command matched an active/dispatched idempotency key or duplicate target.
     */
    DUPLICATE,

    /**
     * Transaction reached terminal resolution (VERIFIED / FAILED / CANCELLED / ROLLED_BACK).
     */
    COMPLETED,

    /**
     * Immediate dispatch was rejected, but rollback of the persisted durable manual intent
     * could not be confirmed; outcome is indeterminate and remains pending reconciliation.
     */
    CLEANUP_PENDING
}

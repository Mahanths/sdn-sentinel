package org.sdnsentinel.security.model;

/**
 * Immutable 11-stage enforcement lifecycle state machine.
 * Every endpoint transitions strictly through explicit states without implicit skips.
 */
public enum EnforcementState {
    /** Initial state when a new enforcement request arrives. */
    NEW,

    /** PolicyDecision received across the EnforcementCommandBus. */
    POLICY_ASSIGNED,

    /** ExecutionPlan compiled with exact cleanup and install steps. */
    PLAN_COMPILED,

    /** ExecutionPlan invariants validated cleanly. */
    VALIDATED,

    /** Enqueued in TransactionScheduler for concurrent execution or rate limit scheduling. */
    QUEUED,

    /** Submitted to ExecutionPlanExecutor for data plane installation. */
    PENDING_INSTALL,

    /** Flow and meter requests submitted to ONOS data plane services. */
    INSTALLING,

    /** Non-blocking wait for data plane meter availability. */
    WAITING_FOR_METERS,

    /** ONOS FlowRuleService / MeterService reports submission accepted. */
    INSTALLED,

    /** VerificationService performing deep field read-back verification against switch tables. */
    VERIFYING,

    /** Closed-loop verification proved active rule exists on switch hardware. */
    VERIFIED,

    /** Flow or meter installation rejected or verification read-back drift detected. */
    FAILED,

    /** Transient failure detected; exponential backoff timer scheduled before retry. */
    RETRY_PENDING,

    /** Re-submitting ExecutionPlan for installation attempt. */
    RETRYING,

    /** Retries exhausted or critical error; LIFO rollback stack triggered. */
    ROLLBACK_PENDING,

    /** Executing rollback cleanup steps against the switch data plane. */
    ROLLING_BACK,

    /** Rollback clean; VerificationService proved zero security flows remain on switch. */
    ROLLED_BACK,

    /** Enforcement transaction exceeded SLA timeout threshold. */
    FAILED_TIMEOUT,

    /** Duplicate execution or correlation ID detected; installation skipped idempotently. */
    SKIPPED_ALREADY_EXECUTED,

    /** Enforcement transaction explicitly cancelled by operator or timeout cleanup. */
    CANCELLED,

    /** Boot-time recovery reconciliation restored switch hardware to stable equilibrium. */
    RECOVERED;

    /**
     * Checks whether this state represents a final terminal state for the transaction.
     *
     * @return true if terminal (`VERIFIED`, `ROLLED_BACK`, `FAILED_TIMEOUT`, `SKIPPED_ALREADY_EXECUTED`, `CANCELLED`, `RECOVERED`), false otherwise
     */
    public boolean isTerminal() {
        return this == VERIFIED || this == ROLLED_BACK || this == FAILED_TIMEOUT ||
               this == SKIPPED_ALREADY_EXECUTED || this == CANCELLED || this == RECOVERED;
    }

    /**
     * Checks whether this state represents a failure or recovery state requiring intervention.
     *
     * @return true if error/rollback state, false otherwise
     */
    public boolean isFailure() {
        return this == FAILED || this == RETRY_PENDING || this == RETRYING ||
               this == ROLLBACK_PENDING || this == ROLLING_BACK ||
               this == ROLLED_BACK || this == FAILED_TIMEOUT;
    }
}

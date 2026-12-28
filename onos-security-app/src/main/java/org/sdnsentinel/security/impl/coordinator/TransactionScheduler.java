package org.sdnsentinel.security.impl.coordinator;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;

/**
 * Hub-and-spoke peer responsible for queueing, rate-limiting, and scheduling enforcement transactions (`Refinement 1`).
 */
public interface TransactionScheduler {

    /**
     * Enqueues a validated enforcement transaction record into the `QUEUED` state.
     *
     * @param record transaction record to schedule
     * @param config active timeout configuration
     * @return updated transaction record transitioned to `QUEUED` or `FAILED_TIMEOUT` if capacity exceeded
     */
    EnforcementTransactionRecord schedule(EnforcementTransactionRecord record, EnforcementTimeoutConfig config);

    /**
     * Evaluates whether a failed transaction is eligible for retry execution (`canRetry`).
     *
     * @param record transaction record evaluating retry
     * @param maxRetries maximum allowed retry attempts
     * @return true if retry count is below limit and state is retryable
     */
    boolean canScheduleRetry(EnforcementTransactionRecord record, int maxRetries);

    /**
     * Transitions a failed record to `RETRY_PENDING` and increments its retry counter.
     *
     * @param record transaction record to schedule for retry
     * @return updated record in `RETRY_PENDING` state
     */
    EnforcementTransactionRecord scheduleRetry(EnforcementTransactionRecord record);
}

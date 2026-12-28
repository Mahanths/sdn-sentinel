package org.sdnsentinel.security.service;

import java.util.function.IntSupplier;

/**
 * Stage 5+ Observability Telemetry Interface (`Rule 10`).
 * Thread-safe registry providing cumulative metrics, moving averages, and latency timing
 * across the enforcement lifecycle.
 * <p>
 * Strict Single-Writer Ownership (`Rule 4`): The {@link org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator}
 * exclusively pushes updates to this registry upon state transitions. This registry never polls
 * external repositories or computes state independently.
 */
public interface EnforcementMetricsRegistry {

    /**
     * Increments the count of actively executing transactions.
     */
    void incrementActive();

    /**
     * Decrements the count of actively executing transactions.
     */
    void decrementActive();

    /**
     * Returns the current number of in-flight active transactions.
     */
    int getActiveTransactions();

    /**
     * Records a fully successful transaction execution loop.
     *
     * @param totalDurationMs total elapsed time in milliseconds
     * @param compileMs elapsed compilation time
     * @param installMs elapsed installation time
     * @param verifyMs elapsed verification time
     */
    void recordSuccess(long totalDurationMs, long compileMs, long installMs, long verifyMs);

    /**
     * Returns the cumulative total of successful transactions.
     */
    long getSuccessfulTransactions();

    /**
     * Records a transaction failure (e.g., timeout, hardware rejection).
     *
     * @param totalDurationMs total elapsed time before failure in milliseconds
     */
    void recordFailure(long totalDurationMs);

    /**
     * Returns the cumulative total of failed transactions.
     */
    long getFailedTransactions();

    /**
     * Records a completed rollback execution.
     *
     * @param rollbackDurationMs total elapsed rollback time in milliseconds
     */
    void recordRollback(long rollbackDurationMs);

    /**
     * Returns the cumulative total of executed rollbacks.
     */
    long getRollbackCount();

    /**
     * Records an incremental retry attempt during execution.
     */
    void recordRetry();

    /**
     * Returns the cumulative total of retries.
     */
    long getRetryCount();

    /**
     * Records a duplicate/idempotent command that was intentionally short-circuited.
     */
    void recordDuplicate();

    /**
     * Returns the cumulative total of duplicated commands.
     */
    long getDuplicateCount();

    /**
     * Registers a supplier to provide real-time queue depth reading.
     * @param queueDepthSupplier supplier delegating to TransactionScheduler
     */
    void setQueueDepthSupplier(IntSupplier queueDepthSupplier);

    /**
     * Records that a new HTTP request has been received by the REST endpoint.
     */
    void recordRequestReceived();

    /**
     * Returns the cumulative total of HTTP requests received.
     */
    long getReceivedRequests();

    /**
     * Records that a request was rejected during validation (checksum, auth, parse error).
     */
    void recordValidationRejection();

    /**
     * Returns the cumulative total of validation rejections.
     */
    long getValidationRejections();

    /**
     * Returns the current depth of the execution queue.
     */
    int getQueueDepth();

    /**
     * Returns the moving average compilation time across successful transactions.
     */
    double getAverageCompileTimeMs();

    /**
     * Returns the moving average installation time across successful transactions.
     */
    double getAverageInstallTimeMs();

    /**
     * Returns the moving average hardware verification time across successful transactions.
     */
    double getAverageVerifyTimeMs();

    /**
     * Returns the moving average rollback execution time.
     */
    double getAverageRollbackTimeMs();

    /**
     * Returns the cumulative sum of all executions (success + failure).
     */
    long getTotalExecutions();

    /**
     * Records a boot-time controller crash recovery event.
     *
     * @param reconciledCount number of transactions successfully reconciled
     */
    void recordControllerRecovery(int reconciledCount);

    /**
     * Returns the cumulative total of controller crash recoveries.
     */
    long getControllerRecoveryCount();
}

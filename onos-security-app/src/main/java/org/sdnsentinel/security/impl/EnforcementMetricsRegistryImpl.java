package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.IntSupplier;

/**
 * Thread-safe, non-blocking telemetry registry utilizing {@link LongAdder} and {@link AtomicLong}.
 * Conforms to `Rule 10` (Read-only observation purity) and `Rule 4` (Single-writer coordinator updates).
 */
@Component(immediate = true, service = EnforcementMetricsRegistry.class)
public class EnforcementMetricsRegistryImpl implements EnforcementMetricsRegistry {

    private final Logger log = LoggerFactory.getLogger(getClass());

    // Gauges
    private final AtomicInteger activeTransactions = new AtomicInteger(0);
    private IntSupplier queueDepthSupplier = () -> 0;

    // Counters
    private final LongAdder successfulTransactions = new LongAdder();
    private final LongAdder failedTransactions = new LongAdder();
    private final LongAdder rollbackCount = new LongAdder();
    private final LongAdder retryCount = new LongAdder();
    private final LongAdder duplicateCount = new LongAdder();
    private final LongAdder receivedRequests = new LongAdder();
    private final LongAdder validationRejections = new LongAdder();
    private final LongAdder controllerRecoveryCount = new LongAdder();

    // Latency Accumulators (Cumulative Sums)
    private final LongAdder totalCompileTimeMs = new LongAdder();
    private final LongAdder totalInstallTimeMs = new LongAdder();
    private final LongAdder totalVerifyTimeMs = new LongAdder();
    private final LongAdder totalRollbackTimeMs = new LongAdder();

    @Activate
    protected void activate() {
        log.info("Activating EnforcementMetricsRegistryImpl (Sub-Slice 5.1)...");
        reset();
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating EnforcementMetricsRegistryImpl...");
    }

    private void reset() {
        activeTransactions.set(0);
        successfulTransactions.reset();
        failedTransactions.reset();
        rollbackCount.reset();
        retryCount.reset();
        duplicateCount.reset();
        receivedRequests.reset();
        validationRejections.reset();
        controllerRecoveryCount.reset();
        totalCompileTimeMs.reset();
        totalInstallTimeMs.reset();
        totalVerifyTimeMs.reset();
        totalRollbackTimeMs.reset();
    }

    @Override
    public void incrementActive() {
        activeTransactions.incrementAndGet();
    }

    @Override
    public void decrementActive() {
        if (activeTransactions.get() > 0) {
            activeTransactions.decrementAndGet();
        }
    }

    @Override
    public int getActiveTransactions() {
        return activeTransactions.get();
    }

    @Override
    public void recordSuccess(long totalDurationMs, long compileMs, long installMs, long verifyMs) {
        successfulTransactions.increment();
        totalCompileTimeMs.add(compileMs);
        totalInstallTimeMs.add(installMs);
        totalVerifyTimeMs.add(verifyMs);
    }

    @Override
    public long getSuccessfulTransactions() {
        return successfulTransactions.sum();
    }

    @Override
    public void recordFailure(long totalDurationMs) {
        failedTransactions.increment();
    }

    @Override
    public long getFailedTransactions() {
        return failedTransactions.sum();
    }

    @Override
    public void recordRollback(long rollbackDurationMs) {
        rollbackCount.increment();
        totalRollbackTimeMs.add(rollbackDurationMs);
    }

    @Override
    public long getRollbackCount() {
        return rollbackCount.sum();
    }

    @Override
    public void recordRetry() {
        retryCount.increment();
    }

    @Override
    public long getRetryCount() {
        return retryCount.sum();
    }

    @Override
    public void recordDuplicate() {
        duplicateCount.increment();
    }

    @Override
    public long getDuplicateCount() {
        return duplicateCount.sum();
    }

    @Override
    public void recordRequestReceived() {
        receivedRequests.increment();
    }

    @Override
    public long getReceivedRequests() {
        return receivedRequests.sum();
    }

    @Override
    public void recordValidationRejection() {
        validationRejections.increment();
    }

    @Override
    public long getValidationRejections() {
        return validationRejections.sum();
    }

    @Override
    public void setQueueDepthSupplier(IntSupplier queueDepthSupplier) {
        this.queueDepthSupplier = queueDepthSupplier != null ? queueDepthSupplier : () -> 0;
    }

    @Override
    public int getQueueDepth() {
        return queueDepthSupplier.getAsInt();
    }

    @Override
    public double getAverageCompileTimeMs() {
        long count = successfulTransactions.sum();
        return count == 0 ? 0.0 : (double) totalCompileTimeMs.sum() / count;
    }

    @Override
    public double getAverageInstallTimeMs() {
        long count = successfulTransactions.sum();
        return count == 0 ? 0.0 : (double) totalInstallTimeMs.sum() / count;
    }

    @Override
    public double getAverageVerifyTimeMs() {
        long count = successfulTransactions.sum();
        return count == 0 ? 0.0 : (double) totalVerifyTimeMs.sum() / count;
    }

    @Override
    public double getAverageRollbackTimeMs() {
        long count = rollbackCount.sum();
        return count == 0 ? 0.0 : (double) totalRollbackTimeMs.sum() / count;
    }

    @Override
    public long getTotalExecutions() {
        return successfulTransactions.sum() + failedTransactions.sum();
    }

    @Override
    public void recordControllerRecovery(int reconciledCount) {
        controllerRecoveryCount.increment();
        log.info("Recorded controller recovery event. Total recoveries: {}, Reconciled TXs: {}", controllerRecoveryCount.sum(), reconciledCount);
    }

    @Override
    public long getControllerRecoveryCount() {
        return controllerRecoveryCount.sum();
    }
}

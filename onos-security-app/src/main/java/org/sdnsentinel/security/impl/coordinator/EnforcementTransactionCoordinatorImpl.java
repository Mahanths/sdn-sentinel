package org.sdnsentinel.security.impl.coordinator;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.event.EnforcementEvent;
import org.sdnsentinel.security.event.EnforcementEventService;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import org.sdnsentinel.security.telemetry.TimingRecorder;
import org.sdnsentinel.security.model.telemetry.TransactionOutcome;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * OSGi Component implementation of {@link EnforcementTransactionCoordinator} (`v5.0` & `Refinement 1`).
 * Orchestrates transaction scheduling, execution, verification, rollback, and recovery through direct peer spokes
 * while enforcing strict host-level mutual exclusion (`Rule 4`) and owning all telemetry dispatch (`Slice 5`).
 */
@Component(immediate = true, service = EnforcementTransactionCoordinator.class)
public class EnforcementTransactionCoordinatorImpl implements EnforcementTransactionCoordinator {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected EnforcementTransactionLockManager lockManager;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected TransactionScheduler scheduler;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected TransactionExecutor executor;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected VerificationCoordinator verifier;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected RollbackCoordinator rollbackCoordinator;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected RecoveryCoordinator recoveryCoordinator;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected EnforcementMetricsRegistry metricsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected EnforcementEventService eventService;

    private EnforcementTimeoutConfig timeoutConfig = EnforcementTimeoutConfig.defaults();
    private final Map<String, EnforcementTransactionRecord> activeTransactions = new ConcurrentHashMap<>();

    @Activate
    public void activate() {
        log.info("Activating EnforcementTransactionCoordinatorImpl (Stage 5+ Hub-and-Spoke Coordinator)...");
        log.info("EnforcementTransactionCoordinatorImpl activated cleanly with timeouts: {}", timeoutConfig);
    }

    @Deactivate
    public void deactivate() {
        log.info("Deactivating EnforcementTransactionCoordinatorImpl...");
    }

    // Binder methods for clean OSGi and unit test injection (`Rule 13`)
    public void bindLockManager(EnforcementTransactionLockManager lockManager) { this.lockManager = lockManager; }
    public void bindScheduler(TransactionScheduler scheduler) { this.scheduler = scheduler; }
    public void bindExecutor(TransactionExecutor executor) { this.executor = executor; }
    public void bindVerifier(VerificationCoordinator verifier) { this.verifier = verifier; }
    public void bindRollback(RollbackCoordinator rollbackCoordinator) { this.rollbackCoordinator = rollbackCoordinator; }
    public void bindRecovery(RecoveryCoordinator recoveryCoordinator) { this.recoveryCoordinator = recoveryCoordinator; }
    public void bindMetricsRegistry(EnforcementMetricsRegistry metricsRegistry) { this.metricsRegistry = metricsRegistry; }
    public void bindEventService(EnforcementEventService eventService) { this.eventService = eventService; }
    
    public void setTimeoutConfig(EnforcementTimeoutConfig timeoutConfig) {
        if (timeoutConfig != null) { this.timeoutConfig = timeoutConfig; }
    }

    private void dispatchEvent(EnforcementEvent.Type type, EnforcementTransactionRecord record) {
        if (eventService != null && record != null) {
            eventService.post(new EnforcementEvent(type, record));
        }
    }

    @Override
    public EnforcementTransactionRecord submit(EnforcementTransactionRecord record) {
        if (record == null) {
            return null;
        }
        
        String mac = record.getHostMac();
        String txId = record.getTransactionId();
        long transactionStartTimeMs = System.currentTimeMillis();
        long compileTimeMs = 0;
        long installTimeMs = 0;
        long verifyTimeMs = 0;

        if (metricsRegistry != null) {
            metricsRegistry.incrementActive();
        }

        if (lockManager == null) {
            record = record.transitionTo(EnforcementState.FAILED, "Internal error: LockManager unavailable");
            dispatchEvent(EnforcementEvent.Type.FAILED, record);
            if (metricsRegistry != null) metricsRegistry.decrementActive();
            return record;
        }

        TimingRecorder.markLockWaitBegin(record);
        boolean locked = lockManager.lock(mac, txId, Math.min(timeoutConfig.getInstallTimeoutMs(), 2000L));
        if (!locked) {
            TimingRecorder.recordOutcome(record, TransactionOutcome.LOCK_TIMEOUT);
            TimingRecorder.markFailure(record);
            record = record.transitionTo(EnforcementState.FAILED, "Host mutex acquisition timed out");
            dispatchEvent(EnforcementEvent.Type.FAILED, record);
            if (metricsRegistry != null) {
                metricsRegistry.decrementActive();
                metricsRegistry.recordFailure(System.currentTimeMillis() - transactionStartTimeMs);
            }
            return record;
        }

        try {
            TimingRecorder.markLockAcquired(record, activeTransactions.size());
            TimingRecorder.markTransactionCreated(record);
            
            activeTransactions.put(txId, record);
            dispatchEvent(EnforcementEvent.Type.QUEUED, record);

            // 1. Scheduling / Compiling
            TimingRecorder.markPolicyEvaluationBegin(record);
            long t0 = System.currentTimeMillis();
            if (scheduler != null) {
                record = scheduler.schedule(record, timeoutConfig);
            } else {
                record = record.transitionTo(EnforcementState.QUEUED);
            }
            activeTransactions.put(txId, record);
            compileTimeMs = System.currentTimeMillis() - t0;
            
            if (record.getCurrentState() == EnforcementState.QUEUED || record.getCurrentState() == EnforcementState.PENDING_INSTALL) {
                dispatchEvent(EnforcementEvent.Type.PLAN_COMPILED, record);
                
                // 2. Executing / Installing
                dispatchEvent(EnforcementEvent.Type.INSTALLING, record);
                TimingRecorder.markFlowSubmissionBegin(record);
                long t1 = System.currentTimeMillis();
                if (executor != null) {
                    record = executor.execute(record, timeoutConfig);
                } else {
                    record = record.transitionTo(EnforcementState.INSTALLING).transitionTo(EnforcementState.INSTALLED);
                }
                activeTransactions.put(txId, record);
                TimingRecorder.markFlowSubmissionComplete(record);
                installTimeMs = System.currentTimeMillis() - t1;
            }

            // 3. Verifying
            if (record.getCurrentState() == EnforcementState.INSTALLED) {
                dispatchEvent(EnforcementEvent.Type.INSTALLED, record);
                dispatchEvent(EnforcementEvent.Type.VERIFYING, record);
                TimingRecorder.markVerificationBegin(record);
                long t2 = System.currentTimeMillis();
                if (verifier != null) {
                    record = verifier.verify(record, timeoutConfig);
                } else {
                    record = record.transitionTo(EnforcementState.VERIFYING).transitionTo(EnforcementState.VERIFIED);
                }
                activeTransactions.put(txId, record);
                TimingRecorder.markVerificationComplete(record);
                verifyTimeMs = System.currentTimeMillis() - t2;
            }

            // 4. Checking Terminal States
            if (record.getCurrentState() == EnforcementState.VERIFIED) {
                dispatchEvent(EnforcementEvent.Type.VERIFIED, record);
                TimingRecorder.recordOutcome(record, TransactionOutcome.SUCCESS);
                if (metricsRegistry != null) {
                    metricsRegistry.recordSuccess(System.currentTimeMillis() - transactionStartTimeMs, compileTimeMs, installTimeMs, verifyTimeMs);
                }
            } else if (record.getCurrentState() == EnforcementState.FAILED || record.getCurrentState() == EnforcementState.FAILED_TIMEOUT) {
                dispatchEvent(EnforcementEvent.Type.FAILED, record);
                TimingRecorder.recordOutcome(record, TransactionOutcome.EXECUTION_FAILED);
                TimingRecorder.markFailure(record);
                if (metricsRegistry != null) {
                    metricsRegistry.recordFailure(System.currentTimeMillis() - transactionStartTimeMs);
                }
                
                dispatchEvent(EnforcementEvent.Type.ROLLING_BACK, record);
                TimingRecorder.markRollbackBegin(record);
                long rollbackT0 = System.currentTimeMillis();
                if (rollbackCoordinator != null) {
                    record = rollbackCoordinator.rollback(record, timeoutConfig);
                } else {
                    record = record.transitionTo(EnforcementState.ROLLED_BACK);
                }
                TimingRecorder.markRollbackComplete(record);
                
                if (metricsRegistry != null) {
                    metricsRegistry.recordRollback(System.currentTimeMillis() - rollbackT0);
                }
                dispatchEvent(EnforcementEvent.Type.ROLLED_BACK, record);
            }

            TimingRecorder.markCleanupBegin(record);
            return record;
        } finally {
            TimingRecorder.markCleanupComplete(record);
            activeTransactions.remove(txId);
            if (metricsRegistry != null) {
                metricsRegistry.decrementActive();
            }
            lockManager.unlock(mac, txId);
        }
    }

    @Override
    public EnforcementTransactionRecord submitManual(EnforcementTransactionRecord record) {
        log.info("[Coordinator Hub] Intercepted manual enforcement request for tx {}", record != null ? record.getTransactionId() : "null");
        return submit(record);
    }

    @Override
    public boolean cancelTransaction(String executionId, String reason) {
        if (executionId == null) return false;
        EnforcementTransactionRecord active = activeTransactions.get(executionId);
        if (active != null && !active.getCurrentState().isTerminal()) {
            EnforcementTransactionRecord cancelled = active.transitionTo(EnforcementState.CANCELLED, reason != null ? reason : "Explicit operator cancellation");
            activeTransactions.put(executionId, cancelled);
            dispatchEvent(EnforcementEvent.Type.CANCELLED, cancelled);
            if (metricsRegistry != null) {
                metricsRegistry.decrementActive();
            }
            if (lockManager != null) {
                lockManager.unlock(active.getHostMac(), active.getTransactionId());
            }
            activeTransactions.remove(executionId);
            log.info("[Coordinator Hub] Successfully cancelled transaction {} (Reason: {})", executionId, reason);
            return true;
        }
        return false;
    }

    @Override
    public List<EnforcementTransactionRecord> runBootReconciliation() {
        if (recoveryCoordinator != null) {
            List<EnforcementTransactionRecord> reconciled = recoveryCoordinator.reconcileOnBoot(timeoutConfig);
            if (metricsRegistry != null) {
                metricsRegistry.recordControllerRecovery(reconciled != null ? reconciled.size() : 0);
            }
            return reconciled;
        }
        return Collections.emptyList();
    }

    @Override
    public EnforcementTimeoutConfig getTimeoutConfig() {
        return timeoutConfig;
    }

    @Override
    public EnforcementTransactionLockManager getLockManager() {
        return lockManager;
    }
}

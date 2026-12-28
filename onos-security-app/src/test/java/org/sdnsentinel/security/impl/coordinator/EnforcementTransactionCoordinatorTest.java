package org.sdnsentinel.security.impl.coordinator;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.PolicyDecision;

import java.util.Collections;
import java.util.List;

import org.sdnsentinel.security.event.EnforcementEventService;
import org.sdnsentinel.security.event.EnforcementEvent;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import java.util.function.IntSupplier;
import java.util.ArrayList;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementTransactionCoordinator} Hub-and-Spoke orchestration (`Rule 13`).
 */
public class EnforcementTransactionCoordinatorTest {

    private EnforcementTransactionCoordinatorImpl coordinator;
    private EnforcementTransactionLockManagerImpl lockManager;
    private DummyScheduler scheduler;
    private DummyExecutor executor;
    private DummyVerifier verifier;
    private DummyRollback rollback;
    private DummyRecovery recovery;
    private DummyMetrics metrics;
    private DummyEventService eventService;

    private static class DummyMetrics implements EnforcementMetricsRegistry {
        int active = 0;
        long success = 0;
        long failed = 0;
        long rollback = 0;
        long recoveries = 0;
        @Override public void incrementActive() { active++; }
        @Override public void decrementActive() { active--; }
        @Override public int getActiveTransactions() { return active; }
        @Override public void recordSuccess(long t, long c, long i, long v) { success++; }
        @Override public long getSuccessfulTransactions() { return success; }
        @Override public void recordFailure(long t) { failed++; }
        @Override public long getFailedTransactions() { return failed; }
        @Override public void recordRollback(long t) { rollback++; }
        @Override public long getRollbackCount() { return rollback; }
        @Override public void recordRetry() {}
        @Override public long getRetryCount() { return 0; }
        @Override public void recordDuplicate() {}
        @Override public long getDuplicateCount() { return 0; }
        @Override public void recordRequestReceived() {}
        @Override public long getReceivedRequests() { return 0; }
        @Override public void recordValidationRejection() {}
        @Override public long getValidationRejections() { return 0; }
        @Override public void setQueueDepthSupplier(IntSupplier s) {}
        @Override public int getQueueDepth() { return 0; }
        @Override public double getAverageCompileTimeMs() { return 0; }
        @Override public double getAverageInstallTimeMs() { return 0; }
        @Override public double getAverageVerifyTimeMs() { return 0; }
        @Override public double getAverageRollbackTimeMs() { return 0; }
        @Override public long getTotalExecutions() { return success + failed; }
        @Override public void recordControllerRecovery(int c) { recoveries++; }
        @Override public long getControllerRecoveryCount() { return recoveries; }
    }

    private static class DummyEventService implements EnforcementEventService {
        List<EnforcementEvent> events = new ArrayList<>();
        @Override public void post(EnforcementEvent event) { events.add(event); }
        @Override public void addListener(org.sdnsentinel.security.event.EnforcementEventListener listener) {}
        @Override public void removeListener(org.sdnsentinel.security.event.EnforcementEventListener listener) {}
    }

    private static class DummyScheduler implements TransactionScheduler {
        @Override
        public EnforcementTransactionRecord schedule(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
            return record.transitionTo(EnforcementState.QUEUED);
        }
        @Override
        public boolean canScheduleRetry(EnforcementTransactionRecord record, int maxRetries) { return record.getRetryCount() < maxRetries; }
        @Override
        public EnforcementTransactionRecord scheduleRetry(EnforcementTransactionRecord record) {
            return record.transitionTo(EnforcementState.RETRY_PENDING);
        }
    }

    private static class DummyExecutor implements TransactionExecutor {
        boolean failExecution = false;
        @Override
        public EnforcementTransactionRecord execute(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
            record = record.transitionTo(EnforcementState.PENDING_INSTALL);
            record = record.transitionTo(EnforcementState.INSTALLING);
            if (failExecution) {
                return record.transitionTo(EnforcementState.FAILED);
            } else {
                return record.transitionTo(EnforcementState.INSTALLED);
            }
        }
    }

    private static class DummyVerifier implements VerificationCoordinator {
        boolean failVerify = false;
        @Override
        public EnforcementTransactionRecord verify(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
            record = record.transitionTo(EnforcementState.VERIFYING);
            if (failVerify) {
                return record.transitionTo(EnforcementState.FAILED);
            } else {
                return record.transitionTo(EnforcementState.VERIFIED);
            }
        }
    }

    private static class DummyRollback implements RollbackCoordinator {
        @Override
        public EnforcementTransactionRecord rollback(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
            record = record.transitionTo(EnforcementState.ROLLBACK_PENDING);
            record = record.transitionTo(EnforcementState.ROLLING_BACK);
            return record.transitionTo(EnforcementState.ROLLED_BACK);
        }
    }

    private static class DummyRecovery implements RecoveryCoordinator {
        @Override
        public List<EnforcementTransactionRecord> reconcileOnBoot(EnforcementTimeoutConfig config) {
            return Collections.emptyList();
        }
        @Override
        public EnforcementTransactionRecord reconcile(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
            return record.transitionTo(EnforcementState.RECOVERED);
        }
    }

    @Before
    public void setUp() {
        lockManager = new EnforcementTransactionLockManagerImpl();
        lockManager.activate();

        scheduler = new DummyScheduler();
        executor = new DummyExecutor();
        verifier = new DummyVerifier();
        rollback = new DummyRollback();
        recovery = new DummyRecovery();
        metrics = new DummyMetrics();
        eventService = new DummyEventService();

        coordinator = new EnforcementTransactionCoordinatorImpl();
        coordinator.bindLockManager(lockManager);
        coordinator.bindScheduler(scheduler);
        coordinator.bindExecutor(executor);
        coordinator.bindVerifier(verifier);
        coordinator.bindRollback(rollback);
        coordinator.bindRecovery(recovery);
        coordinator.bindMetricsRegistry(metrics);
        coordinator.bindEventService(eventService);
        coordinator.activate();
    }

    @After
    public void tearDown() {
        coordinator.deactivate();
        lockManager.deactivate();
    }

    private EnforcementTransactionRecord createTestRecord(String id, String mac) {
        return EnforcementTransactionRecord.initial(id, id, mac, "POL-ISOLATE", org.sdnsentinel.security.model.ActionProfile.ALLOW_NORMAL, org.sdnsentinel.security.model.MeterProfile.MEDIUM);
    }

    @Test
    public void testSuccessfulHubAndSpokeFlow() {
        EnforcementTransactionRecord record = createTestRecord("TX-HUB-SUCCESS", "00:AA:BB:CC:DD:11");
        record = record.transitionTo(EnforcementState.POLICY_ASSIGNED);
        record = record.transitionTo(EnforcementState.PLAN_COMPILED);
        record = record.transitionTo(EnforcementState.VALIDATED);

        EnforcementTransactionRecord result = coordinator.submit(record);

        assertNotNull(result);
        assertEquals(EnforcementState.VERIFIED, result.getCurrentState());
        assertFalse("Host lock must be released after successful verification", lockManager.isLocked("00:AA:BB:CC:DD:11"));
        
        assertEquals("Active metrics should increment then decrement to 0", 0, metrics.getActiveTransactions());
        assertEquals("Should record 1 success", 1, metrics.getSuccessfulTransactions());
        
        assertFalse("Should dispatch versioned events", eventService.events.isEmpty());
        assertTrue(eventService.events.stream().anyMatch(e -> e.type() == EnforcementEvent.Type.VERIFIED));
    }

    @Test
    public void testExecutionFailureTriggersRollbackAndReleasesLock() {
        executor.failExecution = true;
        EnforcementTransactionRecord record = createTestRecord("TX-HUB-FAIL", "00:AA:BB:CC:DD:22");
        record = record.transitionTo(EnforcementState.POLICY_ASSIGNED);
        record = record.transitionTo(EnforcementState.PLAN_COMPILED);
        record = record.transitionTo(EnforcementState.VALIDATED);

        EnforcementTransactionRecord result = coordinator.submit(record);

        assertNotNull(result);
        assertEquals(EnforcementState.ROLLED_BACK, result.getCurrentState());
        assertFalse("Host lock must be released after rollback withdrawal", lockManager.isLocked("00:AA:BB:CC:DD:22"));
    }

    @Test
    public void testLockContentionAbortsEarlyWithoutExecution() {
        String mac = "00:AA:BB:CC:DD:33";
        // Pre-lock the MAC address with another active transaction
        assertTrue(lockManager.tryLock(mac, "EXISTING-TX-OWNER"));

        EnforcementTransactionRecord record = createTestRecord("TX-BLOCKED", mac);
        record = record.transitionTo(EnforcementState.POLICY_ASSIGNED);
        record = record.transitionTo(EnforcementState.PLAN_COMPILED);
        record = record.transitionTo(EnforcementState.VALIDATED);

        EnforcementTransactionRecord result = coordinator.submit(record);

        assertNotNull(result);
        assertEquals("Should transition to FAILED when host mutex cannot be acquired", EnforcementState.FAILED, result.getCurrentState());
        assertEquals("EXISTING-TX-OWNER", lockManager.getOwner(mac));
    }

    @Test
    public void testBootReconciliationCall() {
        List<EnforcementTransactionRecord> reconciled = coordinator.runBootReconciliation();
        assertNotNull(reconciled);
        assertTrue(reconciled.isEmpty());
    }
}

package org.sdnsentinel.security.impl;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementMetricsRegistryImpl} thread-safety and moving average calculations.
 */
public class EnforcementMetricsRegistryImplTest {

    private EnforcementMetricsRegistry registry;

    @Before
    public void setUp() {
        EnforcementMetricsRegistryImpl impl = new EnforcementMetricsRegistryImpl();
        impl.activate();
        this.registry = impl;
    }

    @Test
    public void testActiveTransactions() {
        assertEquals(0, registry.getActiveTransactions());
        registry.incrementActive();
        registry.incrementActive();
        assertEquals(2, registry.getActiveTransactions());
        registry.decrementActive();
        assertEquals(1, registry.getActiveTransactions());
        registry.decrementActive();
        assertEquals(0, registry.getActiveTransactions());
        // Should not drop below 0
        registry.decrementActive();
        assertEquals(0, registry.getActiveTransactions());
    }

    @Test
    public void testAveragesCalculation() {
        // Record 3 successful transactions
        registry.recordSuccess(100, 10, 50, 40);
        registry.recordSuccess(150, 20, 100, 30);
        registry.recordSuccess(200, 30, 150, 20);

        assertEquals(3, registry.getSuccessfulTransactions());
        assertEquals(3, registry.getTotalExecutions());
        
        // Averages: Compile (10+20+30)/3 = 20
        assertEquals(20.0, registry.getAverageCompileTimeMs(), 0.01);
        
        // Averages: Install (50+100+150)/3 = 100
        assertEquals(100.0, registry.getAverageInstallTimeMs(), 0.01);
        
        // Averages: Verify (40+30+20)/3 = 30
        assertEquals(30.0, registry.getAverageVerifyTimeMs(), 0.01);

        // Failures should not affect success averages
        registry.recordFailure(500);
        assertEquals(4, registry.getTotalExecutions());
        assertEquals(1, registry.getFailedTransactions());
        assertEquals(20.0, registry.getAverageCompileTimeMs(), 0.01);
    }

    @Test
    public void testRollbackMetrics() {
        registry.recordRollback(50);
        registry.recordRollback(150);
        
        assertEquals(2, registry.getRollbackCount());
        assertEquals(100.0, registry.getAverageRollbackTimeMs(), 0.01);
    }

    @Test
    public void testQueueDepthSupplier() {
        registry.setQueueDepthSupplier(() -> 42);
        assertEquals(42, registry.getQueueDepth());
        
        registry.setQueueDepthSupplier(null);
        assertEquals(0, registry.getQueueDepth());
    }

    @Test
    public void testConcurrentUpdates() throws InterruptedException {
        int threadCount = 10;
        int updatesPerThread = 1000;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(threadCount);

        for (int i = 0; i < threadCount; i++) {
            executor.submit(() -> {
                for (int j = 0; j < updatesPerThread; j++) {
                    registry.incrementActive();
                    registry.recordSuccess(10, 2, 5, 3);
                    registry.recordRetry();
                    registry.decrementActive();
                }
                latch.countDown();
            });
        }

        boolean completed = latch.await(10, java.util.concurrent.TimeUnit.SECONDS);
        assertTrue("Concurrent test timed out", completed);

        long expectedTotal = (long) threadCount * updatesPerThread;
        assertEquals(0, registry.getActiveTransactions());
        assertEquals(expectedTotal, registry.getSuccessfulTransactions());
        assertEquals(expectedTotal, registry.getRetryCount());
        assertEquals(2.0, registry.getAverageCompileTimeMs(), 0.01);
        
        executor.shutdown();
    }
}

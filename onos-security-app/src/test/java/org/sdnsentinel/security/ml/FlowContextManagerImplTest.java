package org.sdnsentinel.security.ml;

import org.junit.Before;
import org.junit.Test;
import org.onlab.packet.MacAddress;
import org.sdnsentinel.security.impl.ml.FlowContextManagerImpl;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.service.ml.FlowStateMachineService;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class FlowContextManagerImplTest {

    private FlowContextManagerImpl contextManager;
    private FlowStateMachineService mockStateMachineService;

    @Before
    public void setUp() {
        mockStateMachineService = mock(FlowStateMachineService.class);
        contextManager = new FlowContextManagerImpl();
        // Inject mock via reflection or assume a package-private setter if available.
        // For standard OSGi testing, direct field injection is common.
        try {
            java.lang.reflect.Field f = contextManager.getClass().getDeclaredField("flowStateMachineService");
            f.setAccessible(true);
            f.set(contextManager, mockStateMachineService);
        } catch (Exception e) {
            fail("Failed to inject mock state machine service");
        }
    }

    @Test
    public void testContextCreationAndReuse() {
        String flowKey = "10.0.0.1:5000-10.0.0.2:80-TCP";
        MacAddress src = MacAddress.valueOf("00:00:00:00:00:01");
        MacAddress dst = MacAddress.valueOf("00:00:00:00:00:02");
        long timestamp = 1000L;

        // Create new
        FlowContext ctx1 = contextManager.getOrCreateContext(flowKey, "10.0.0.1", src, dst, timestamp);
        assertNotNull(ctx1);
        assertEquals(FlowContext.EvaluationState.NOT_EVALUATED, ctx1.getEvaluationState().get());

        // Reuse existing
        FlowContext ctx2 = contextManager.getOrCreateContext(flowKey, "10.0.0.1", src, dst, timestamp + 10);
        assertSame("Should return the exact same instance", ctx1, ctx2);
    }

    @Test
    public void testShouldEvaluate_FinTrigger() {
        String flowKey = "fin-flow-key";
        FlowContext ctx = contextManager.getOrCreateContext(flowKey, "10.0.0.1", null, null, 1000L);
        
        // Even with 0 packets and 0 duration, a terminal packet (FIN/RST) should trigger evaluation
        assertTrue("FIN packet should force evaluation", contextManager.shouldEvaluate(ctx, true));
    }

    @Test
    public void testShouldEvaluate_MinPacketsAndDuration() {
        String flowKey = "normal-flow-key";
        long start = System.currentTimeMillis();
        FlowContext ctx = contextManager.getOrCreateContext(flowKey, "10.0.0.1", null, null, start);
        
        // Default properties: minPackets=20, minSeconds=3
        assertFalse("Should not evaluate immediately", contextManager.shouldEvaluate(ctx, false));

        // Add packets but not enough time
        for (int i = 0; i < 20; i++) {
            ctx.getAccumulator().recordPacket(true, 100, start, 20, false, false);
        }
        assertFalse("Should not evaluate: time not met", contextManager.shouldEvaluate(ctx, false));

        // Add time but not enough packets
        FlowContext timeCtx = contextManager.getOrCreateContext("time-flow", "10.0.0.1", null, null, start);
        timeCtx.setLastSeenTimestamp(start + 4000L);
        assertFalse("Should not evaluate: packets not met", contextManager.shouldEvaluate(timeCtx, false));

        // Add both packets and time
        ctx.setLastSeenTimestamp(start + 4000L);
        assertTrue("Should evaluate when both thresholds met", contextManager.shouldEvaluate(ctx, false));
    }

    @Test
    public void testCASRaceProtection() throws InterruptedException {
        String flowKey = "race-flow";
        FlowContext ctx = contextManager.getOrCreateContext(flowKey, "10.0.0.1", null, null, 1000L);

        int threads = 10;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch latch = new CountDownLatch(threads);
        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger failCount = new AtomicInteger(0);

        // 10 threads simultaneously try to lock the flow for evaluation
        for (int i = 0; i < threads; i++) {
            pool.submit(() -> {
                if (contextManager.acquireEvaluation(ctx)) {
                    successCount.incrementAndGet();
                    contextManager.delegateEvaluation(ctx);
                } else {
                    failCount.incrementAndGet();
                }
                latch.countDown();
            });
        }

        latch.await(2, TimeUnit.SECONDS);
        pool.shutdown();

        assertEquals("Only exactly one thread should succeed via CAS", 1, successCount.get());
        assertEquals("The other threads must fail", 9, failCount.get());
        verify(mockStateMachineService, times(1)).processMlEvaluation(any(FlowContext.class));
    }

    @Test
    public void testCleanup() {
        String flowKey = "cleanup-flow";
        FlowContext ctx = contextManager.getOrCreateContext(flowKey, "10.0.0.1", null, null, 1000L);
        assertNotNull(contextManager.getContext(flowKey));

        contextManager.cleanup(flowKey);
        assertNull("Context should be removed", contextManager.getContext(flowKey));
    }
}

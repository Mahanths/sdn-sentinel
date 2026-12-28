package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.CommandStatus;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link AuditServiceImpl} thread safety, ordering, and filtering.
 */
public class AuditServiceImplTest {

    private AuditServiceImpl auditService;

    @Before
    public void setUp() {
        auditService = new AuditServiceImpl();
        auditService.activate();
    }

    @After
    public void tearDown() {
        auditService.deactivate();
    }

    @Test
    public void testRecordAuditAndRetrieve() {
        CommandAuditRecord r1 = CommandAuditRecord.of(
                "CMD-101", "IDEMP-001", "TX-201", AuditType.MANUAL_REQUEST, "admin", "INC-101", "Test request", CommandStatus.QUEUED, "Dispatched to coordinator"
        );
        boolean saved = auditService.recordAudit(r1);
        assertTrue("Audit record should be saved", saved);

        List<CommandAuditRecord> trail = auditService.getAuditTrail("CMD-101");
        assertEquals("Should retrieve exactly 1 record for CMD-101", 1, trail.size());
        assertEquals("CMD-101", trail.get(0).getCommandId());
        assertEquals("TX-201", trail.get(0).getExecutionId());
        assertEquals(AuditType.MANUAL_REQUEST, trail.get(0).getAuditType());
    }

    @Test
    public void testNullRecordRejected() {
        assertFalse("Null audit record should return false", auditService.recordAudit(null));
        assertTrue("All audit records should be empty", auditService.getAllAuditRecords().isEmpty());
    }

    @Test
    public void testGetAuditTrailByExecutionId() {
        CommandAuditRecord r1 = CommandAuditRecord.of(
                "CMD-201", "IDEMP-201", "TX-500", AuditType.DEMO_STARTED, "system", "DEMO", "Run demo", CommandStatus.DISPATCHED, "Demo started"
        );
        auditService.recordAudit(r1);

        List<CommandAuditRecord> byExec = auditService.getAuditTrail("TX-500");
        assertEquals(1, byExec.size());
        assertEquals("CMD-201", byExec.get(0).getCommandId());
    }

    @Test
    public void testConcurrentAuditRecording() throws InterruptedException {
        int threads = 10;
        int recordsPerThread = 100;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch latch = new CountDownLatch(threads);

        for (int i = 0; i < threads; i++) {
            final int threadId = i;
            pool.submit(() -> {
                try {
                    for (int j = 0; j < recordsPerThread; j++) {
                        auditService.recordAudit(CommandAuditRecord.of(
                                "CMD-" + threadId + "-" + j, "IDEMP-" + j, "TX-" + j,
                                AuditType.MANUAL_REQUEST, "admin", "INC-1", "Concurrent test",
                                CommandStatus.VALIDATED, ""
                        ));
                    }
                } finally {
                    latch.countDown();
                }
            });
        }

        assertTrue("Concurrent recording must finish within 5 seconds", latch.await(5, TimeUnit.SECONDS));
        pool.shutdown();

        assertEquals("Total records must equal threads * recordsPerThread",
                threads * recordsPerThread, auditService.getAllAuditRecords().size());
    }
}

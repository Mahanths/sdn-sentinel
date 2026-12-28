package org.sdnsentinel.security.impl;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit test verifying {@link EnforcementTransactionRecord} immutability, state transitions, and properties.
 */
public class EnforcementTransactionRecordTest {

    @Test
    public void testInitialRecordCreationAndImmutability() {
        EnforcementTransactionRecord initial = EnforcementTransactionRecord.initial(
                "EXEC-101", "COR-101", "00:11:22:33:44:55", "POL-QUARANTINE",
                ActionProfile.QUARANTINE, MeterProfile.MEDIUM
        );

        assertNotNull(initial);
        assertEquals("EXEC-101", initial.getExecutionId());
        assertEquals("COR-101", initial.getCorrelationId());
        assertEquals("00:11:22:33:44:55", initial.getHostMac());
        assertEquals("POL-QUARANTINE", initial.getPolicyId());
        assertEquals(EnforcementState.NEW, initial.getCurrentState());
        assertEquals(EnforcementState.NEW, initial.getPreviousState());
        assertEquals(0, initial.getRetryCount());
        assertEquals("PENDING", initial.getVerificationResult());
        assertFalse(initial.getCurrentState().isTerminal());
    }

    @Test
    public void testAppendOnlyStateTransitionsAndDurationCalculation() throws InterruptedException {
        long start = System.currentTimeMillis();
        EnforcementTransactionRecord initial = EnforcementTransactionRecord.initial(
                "EXEC-202", "COR-202", "AA:BB:CC:DD:EE:FF", "POL-BLOCK",
                ActionProfile.HARD_BLOCK, MeterProfile.HIGH
        );

        Thread.sleep(10); // Simulate processing delay
        EnforcementTransactionRecord next = initial.transitionTo(
                EnforcementState.INSTALLED, "Flow rule accepted by ONOS", 0, start, "PENDING", "NONE"
        );

        assertEquals("EXEC-202", next.getExecutionId());
        assertEquals(EnforcementState.INSTALLED, next.getCurrentState());
        assertEquals(EnforcementState.NEW, next.getPreviousState());
        assertTrue("Duration must reflect elapsed time since initial start timestamp", next.getDurationMs() >= 10);
        assertFalse(next.getCurrentState().isTerminal());

        EnforcementTransactionRecord verified = next.transitionTo(
                EnforcementState.VERIFIED, "Read-back verified rule on switch", 0, start, "PASS", "NONE"
        );

        assertEquals(EnforcementState.VERIFIED, verified.getCurrentState());
        assertEquals(EnforcementState.INSTALLED, verified.getPreviousState());
        assertEquals("PASS", verified.getVerificationResult());
        assertTrue(verified.getCurrentState().isTerminal());
    }
}

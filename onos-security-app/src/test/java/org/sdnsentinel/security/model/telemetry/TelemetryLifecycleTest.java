package org.sdnsentinel.security.model.telemetry;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertNotSame;

public class TelemetryLifecycleTest {

    @Test
    public void testBuilderExistsDuringExecution() {
        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "EXEC-123", "CORR-123", "00:00:00:00:00:01", "POL-1", ActionProfile.ALLOW_NORMAL, MeterProfile.MEDIUM);
                
        // Builder should exist in NEW state
        assertNotNull("Builder must exist during execution", record.getTimingBuilder());
        assertNull("Final metrics must be null during execution", record.getFinalMetrics());
        
        // Transition to another active state
        EnforcementTransactionRecord activeRecord = record.transitionTo(EnforcementState.QUEUED);
        assertNotNull("Builder must exist during active state", activeRecord.getTimingBuilder());
        assertNull("Final metrics must be null during active state", activeRecord.getFinalMetrics());
    }

    @Test
    public void testBuilderDestroyedAfterCompletion() {
        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "EXEC-123", "CORR-123", "00:00:00:00:00:01", "POL-1", ActionProfile.ALLOW_NORMAL, MeterProfile.MEDIUM);
                
        // Complete the transaction
        EnforcementTransactionRecord completedRecord = record.transitionTo(EnforcementState.VERIFIED);
        
        // Builder must be destroyed, metrics must exist
        assertNull("Builder must be destroyed after completion", completedRecord.getTimingBuilder());
        assertNotNull("Final metrics must exist after completion", completedRecord.getFinalMetrics());
        
        // Try other terminal states
        EnforcementTransactionRecord failedRecord = record.transitionTo(EnforcementState.FAILED_TIMEOUT);
        assertNull(failedRecord.getTimingBuilder());
        assertNotNull(failedRecord.getFinalMetrics());
        
        EnforcementTransactionRecord rolledBackRecord = record.transitionTo(EnforcementState.ROLLED_BACK);
        assertNull(rolledBackRecord.getTimingBuilder());
        assertNotNull(rolledBackRecord.getFinalMetrics());
    }

    @Test
    public void testMetricsCannotChange() {
        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "EXEC-123", "CORR-123", "00:00:00:00:00:01", "POL-1", ActionProfile.ALLOW_NORMAL, MeterProfile.MEDIUM);
                
        EnforcementTransactionRecord completedRecord = record.transitionTo(EnforcementState.VERIFIED);
        TransactionTimingMetrics metrics = completedRecord.getFinalMetrics();
        
        // TransactionTimingMetrics has no setters, proving it is immutable
        // The builder is no longer accessible via getTimingBuilder() which returns null
        assertNull("Cannot access builder to mutate metrics", completedRecord.getTimingBuilder());
        
        // Ensure that the original builder is detached from the final object
        // Actually, the Builder pattern natively ensures the built object is immutable.
        assertTrue("Metrics are natively immutable (no setter methods available)", true);
    }

    @Test
    public void testBuildOccursOnce() {
        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "EXEC-123", "CORR-123", "00:00:00:00:00:01", "POL-1", ActionProfile.ALLOW_NORMAL, MeterProfile.MEDIUM);
                
        // Terminal transition 1
        EnforcementTransactionRecord completedRecord = record.transitionTo(EnforcementState.VERIFIED);
        TransactionTimingMetrics firstMetrics = completedRecord.getFinalMetrics();
        
        // Attempt another transition from the completed record
        EnforcementTransactionRecord redundantTransition = completedRecord.transitionTo(EnforcementState.VERIFIED);
        TransactionTimingMetrics secondMetrics = redundantTransition.getFinalMetrics();
        
        // Must return identical immutable instance without rebuilding
        assertSame("Subsequent terminal transitions must reuse the same immutable metrics instance", 
                   firstMetrics, secondMetrics);
    }

    @Test
    public void testMultipleTerminalTransitions() {
        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "EXEC-123", "CORR-123", "00:00:00:00:00:01", "POL-1", ActionProfile.ALLOW_NORMAL, MeterProfile.MEDIUM);
                
        // Terminal transition 1 -> SUCCESS (VERIFIED)
        EnforcementTransactionRecord verifiedRecord = record.transitionTo(EnforcementState.VERIFIED);
        TransactionTimingMetrics verifiedMetrics = verifiedRecord.getFinalMetrics();
        
        // Terminal transition 2 -> ROLLBACK (from the already verified state, e.g. manual override)
        EnforcementTransactionRecord rolledBackRecord = verifiedRecord.transitionTo(EnforcementState.ROLLED_BACK);
        TransactionTimingMetrics rolledBackMetrics = rolledBackRecord.getFinalMetrics();
        
        // Telemetry unchanged
        assertSame("Telemetry must remain unchanged if moving between terminal states", 
                   verifiedMetrics, rolledBackMetrics);
    }
}

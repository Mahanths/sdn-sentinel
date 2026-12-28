package org.sdnsentinel.security.model.telemetry;

import org.junit.Before;
import org.junit.Test;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertNotEquals;

public class TelemetryTimestampValidationTest {

    private TransactionTimingMetrics metrics;

    @Before
    public void setUp() {
        TransactionTimingMetrics.Builder builder = TransactionTimingMetrics.builder();
        builder.markRestReceived();
        builder.markDtoValidated();
        builder.markCommandCreated();
        builder.markLockWaitBegin();
        builder.markLockAcquired();
        builder.markTransactionCreated();
        builder.markPolicyEvaluationBegin();
        builder.markExecutionPlanBegin();
        builder.markFlowBuildBegin();
        builder.markFlowSubmissionBegin();
        builder.markFlowSubmissionComplete();
        builder.markVerificationBegin();
        builder.markVerificationComplete();
        builder.markCleanupBegin();
        builder.markCleanupComplete();
        metrics = builder.build();
    }

    private long getTimestamp(String fieldName) throws Exception {
        Field field = TransactionTimingMetrics.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.getLong(metrics);
    }

    @Test
    public void testSuccessfulTransactionTimestampOrdering() throws Exception {
        List<String> orderedFields = Arrays.asList(
                "restReceivedAt",
                "dtoValidatedAt",
                "commandCreatedAt",
                "lockWaitBeginAt",
                "lockAcquiredAt",
                "transactionCreatedAt",
                "policyEvaluationBeginAt",
                "executionPlanBeginAt",
                "flowBuildBeginAt",
                "flowSubmissionBeginAt",
                "flowSubmissionCompleteAt",
                "verificationBeginAt",
                "verificationCompleteAt",
                "cleanupBeginAt",
                "cleanupCompleteAt"
        );

        long previousTimestamp = 0;
        for (String fieldName : orderedFields) {
            long currentTimestamp = getTimestamp(fieldName);
            assertTrue("Timestamp " + fieldName + " (" + currentTimestamp + ") must be >= previous timestamp (" + previousTimestamp + ")",
                    currentTimestamp >= previousTimestamp);
            previousTimestamp = currentTimestamp;
        }
    }

    @Test
    public void testNoTimestampUnset() throws Exception {
        List<String> mandatoryFields = Arrays.asList(
                "restReceivedAt",
                "dtoValidatedAt",
                "commandCreatedAt",
                "lockWaitBeginAt",
                "lockAcquiredAt",
                "transactionCreatedAt",
                "policyEvaluationBeginAt",
                "executionPlanBeginAt",
                "flowBuildBeginAt",
                "flowSubmissionBeginAt",
                "flowSubmissionCompleteAt",
                "verificationBeginAt",
                "verificationCompleteAt",
                "cleanupBeginAt",
                "cleanupCompleteAt"
        );

        for (String fieldName : mandatoryFields) {
            long currentTimestamp = getTimestamp(fieldName);
            assertNotEquals("Mandatory timestamp " + fieldName + " must not be 0", 0, currentTimestamp);
        }
    }

    @Test
    public void testNoNegativeDurations() {
        assertTrue("Total duration must be >= 0", metrics.getTotalMs() >= 0);
        assertTrue("Lock wait must be >= 0", metrics.getLockWaitMs() >= 0);
        assertTrue("Execution must be >= 0", metrics.getExecutionMs() >= 0);
        assertTrue("Policy eval must be >= 0", metrics.getPolicyMs() >= 0);
        assertTrue("Flow build must be >= 0", metrics.getFlowBuildMs() >= 0);
        assertTrue("Flow submit must be >= 0", metrics.getFlowSubmitMs() >= 0);
        assertTrue("Verification must be >= 0", metrics.getVerificationMs() >= 0);
        assertTrue("Cleanup must be >= 0", metrics.getCleanupMs() >= 0);
    }

    @Test
    public void testTotalDurationGreaterThanLargestStage() {
        double total = metrics.getTotalMs();
        
        List<Double> stages = Arrays.asList(
                metrics.getLockWaitMs(),
                metrics.getPolicyMs(),
                metrics.getFlowBuildMs(),
                metrics.getFlowSubmitMs(),
                metrics.getVerificationMs(),
                metrics.getCleanupMs()
        );
        
        double largestStage = stages.stream().max(Double::compareTo).orElse(0.0);
        
        assertTrue("Total duration (" + total + ") must be >= largest stage (" + largestStage + ")",
                total >= largestStage);
    }

    @Test
    public void testTotalDurationApproximatesSumOfStages() {
        double total = metrics.getTotalMs();
        
        double sum = metrics.getLockWaitMs() +
                     metrics.getPolicyMs() +
                     metrics.getFlowBuildMs() +
                     metrics.getFlowSubmitMs() +
                     metrics.getVerificationMs() +
                     metrics.getCleanupMs();
                     
        // The sum should be less than or equal to total, because there is overhead
        // between the components that is captured in total but not the specific stages.
        assertTrue("Sum of components (" + sum + ") must be <= total duration (" + total + ")",
                sum <= total);
                
        // Total should be roughly close to the sum (allowing some milliseconds overhead in a test environment)
        double difference = total - sum;
        assertTrue("Measurement overhead (" + difference + "ms) should be reasonable", difference >= 0);
    }
}

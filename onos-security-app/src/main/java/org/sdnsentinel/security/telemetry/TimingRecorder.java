package org.sdnsentinel.security.telemetry;

import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics;
import org.sdnsentinel.security.model.telemetry.TransactionOutcome;

/**
 * Phase 11: End-to-End Pipeline Telemetry.
 * Passive instrumentation layer that isolates timing measurements from enforcement business logic.
 */
public final class TimingRecorder {

    // Helper interface for objects that carry a TransactionTimingMetrics.Builder
    public interface TelemetryCarrier {
        TransactionTimingMetrics.Builder getTimingBuilder();
    }

    private TimingRecorder() {
        // utility class
    }

    public static void markRestReceived(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markRestReceived();
        }
    }

    public static void markDtoValidated(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markDtoValidated();
        }
    }

    public static void markCommandCreated(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markCommandCreated();
        }
    }

    public static void markLockWaitBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markLockWaitBegin();
        }
    }

    public static void recordThreadName(TelemetryCarrier context, String threadName) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().threadName(threadName);
        }
    }

    public static void markLockAcquired(TelemetryCarrier context, int queueLength) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markLockAcquired().queueLengthWhenEntered(queueLength);
        }
    }

    public static void markTransactionCreated(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markTransactionCreated();
        }
    }

    public static void markPolicyEvaluationBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markPolicyEvaluationBegin();
        }
    }

    public static void markExecutionPlanBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markExecutionPlanBegin();
        }
    }

    public static void markFlowBuildBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markFlowBuildBegin();
        }
    }

    public static void markFlowSubmissionBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markFlowSubmissionBegin();
        }
    }

    public static void markFlowSubmissionComplete(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markFlowSubmissionComplete();
        }
    }

    public static void markVerificationBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markVerificationBegin();
        }
    }

    public static void markVerificationRetry(TelemetryCarrier context, long durationNs) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().addVerificationRetry(durationNs);
        }
    }

    public static void markVerificationComplete(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markVerificationComplete();
        }
    }

    public static void markRollbackBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markRollbackBegin();
        }
    }

    public static void markRollbackComplete(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markRollbackComplete();
        }
    }

    public static void markCleanupBegin(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markCleanupBegin();
        }
    }

    public static void markCleanupComplete(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markCleanupComplete();
        }
    }

    public static void recordOutcome(TelemetryCarrier context, TransactionOutcome outcome) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().outcome(outcome);
        }
    }

    public static void markFailure(TelemetryCarrier context) {
        if (context != null && context.getTimingBuilder() != null) {
            context.getTimingBuilder().markFailure();
        }
    }
}

package org.sdnsentinel.security.model.ml;

/**
 * Encapsulates the outcome of the ML state machine evaluation.
 */
public class EvaluationResult {
    
    private final boolean success;
    private final FlowContext.FlowState resultingState;
    private final String reason;

    private EvaluationResult(boolean success, FlowContext.FlowState resultingState, String reason) {
        this.success = success;
        this.resultingState = resultingState;
        this.reason = reason;
    }

    public static EvaluationResult success(FlowContext.FlowState state) {
        return new EvaluationResult(true, state, "Success");
    }

    public static EvaluationResult failure(String reason) {
        return new EvaluationResult(false, null, reason);
    }

    public boolean isSuccess() {
        return success;
    }

    public FlowContext.FlowState getResultingState() {
        return resultingState;
    }
    
    public String getReason() {
        return reason;
    }
}

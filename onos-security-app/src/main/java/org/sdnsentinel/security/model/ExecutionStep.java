package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Map;
import java.util.Objects;

/**
 * Represents a single atomic step within an ExecutionPlan (e.g., install flow rule, submit meter, withdraw intent).
 * Each step includes an undo descriptor so the RollbackEngine can reverse it if a subsequent step fails.
 */
public class ExecutionStep implements Serializable {
    private static final long serialVersionUID = 1L;

    public enum StepType {
        INSTALL_FLOW,
        REMOVE_FLOW,
        CREATE_METER,
        REMOVE_METER,
        SUBMIT_INTENT,
        WITHDRAW_INTENT,
        UPDATE_STORE
    }

    private final String stepId;
    private final StepType type;
    private final String targetIdentifier; // e.g., flowId, meterId, mac address
    private final Map<String, String> parameters;
    private final ExecutionStep undoStep;

    public ExecutionStep(String stepId, StepType type, String targetIdentifier,
                         Map<String, String> parameters, ExecutionStep undoStep) {
        this.stepId = stepId;
        this.type = type;
        this.targetIdentifier = targetIdentifier;
        this.parameters = parameters;
        this.undoStep = undoStep;
    }

    public String getStepId() { return stepId; }
    public StepType getType() { return type; }
    public String getTargetIdentifier() { return targetIdentifier; }
    public Map<String, String> getParameters() { return parameters; }
    public ExecutionStep getUndoStep() { return undoStep; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ExecutionStep that = (ExecutionStep) o;
        return Objects.equals(stepId, that.stepId) &&
               type == that.type &&
               Objects.equals(targetIdentifier, that.targetIdentifier);
    }

    @Override
    public int hashCode() {
        return Objects.hash(stepId, type, targetIdentifier);
    }

    @Override
    public String toString() {
        return "ExecutionStep{" +
               "id='" + stepId + '\'' +
               ", type=" + type +
               ", target='" + targetIdentifier + '\'' +
               '}';
    }
}

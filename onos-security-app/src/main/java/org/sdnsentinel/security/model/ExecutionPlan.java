package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Represents the compiled execution plan produced by the PolicyEngine/ExecutionPlanner.
 * Contains ordered execution steps along with grouping flags for parallel execution.
 */
public class ExecutionPlan implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String planId;
    private final String transactionId;
    private final Policy sourcePolicy;
    private final List<ExecutionStep> cleanupSteps;
    private final List<ExecutionStep> installSteps;
    private final boolean requiresVerification;

    public ExecutionPlan(String planId, String transactionId, Policy sourcePolicy,
                         List<ExecutionStep> cleanupSteps, List<ExecutionStep> installSteps,
                         boolean requiresVerification) {
        this.planId = planId;
        this.transactionId = transactionId;
        this.sourcePolicy = sourcePolicy;
        this.cleanupSteps = cleanupSteps != null ? new ArrayList<>(cleanupSteps) : new ArrayList<>();
        this.installSteps = installSteps != null ? new ArrayList<>(installSteps) : new ArrayList<>();
        this.requiresVerification = requiresVerification;
    }

    public String getPlanId() { return planId; }
    public String getTransactionId() { return transactionId; }
    public Policy getSourcePolicy() { return sourcePolicy; }
    public List<ExecutionStep> getCleanupSteps() { return Collections.unmodifiableList(cleanupSteps); }
    public List<ExecutionStep> getInstallSteps() { return Collections.unmodifiableList(installSteps); }
    public boolean isRequiresVerification() { return requiresVerification; }

    /**
     * Gets all execution steps in sequence (cleanup steps followed by install steps).
     *
     * @return combined list of steps
     */
    public List<ExecutionStep> getAllSteps() {
        List<ExecutionStep> all = new ArrayList<>(cleanupSteps.size() + installSteps.size());
        all.addAll(cleanupSteps);
        all.addAll(installSteps);
        return Collections.unmodifiableList(all);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ExecutionPlan that = (ExecutionPlan) o;
        return requiresVerification == that.requiresVerification &&
               Objects.equals(planId, that.planId) &&
               Objects.equals(transactionId, that.transactionId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(planId, transactionId, requiresVerification);
    }

    @Override
    public String toString() {
        return "ExecutionPlan{" +
               "planId='" + planId + '\'' +
               ", txId='" + transactionId + '\'' +
               ", cleanup=" + cleanupSteps.size() +
               ", install=" + installSteps.size() +
               '}';
    }
}

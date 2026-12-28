package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for policy evaluations (`POST /onos/v1/security/policies/evaluate/*`).
 * Strictly contract-only: encapsulates target policy ID, target state, reason, and correlation ID.
 */
public final class PolicyDecisionDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String targetPolicyId;
    private final String targetState;
    private final String reason;
    private final String correlationId;

    public PolicyDecisionDto() {
        this.targetPolicyId = "";
        this.targetState = "MONITORED";
        this.reason = "";
        this.correlationId = "";
    }

    public PolicyDecisionDto(String targetPolicyId, String targetState, String reason, String correlationId) {
        this.targetPolicyId = targetPolicyId != null ? targetPolicyId : "";
        this.targetState = targetState != null ? targetState : "MONITORED";
        this.reason = reason != null ? reason : "";
        this.correlationId = correlationId != null ? correlationId : "";
    }

    public String getTargetPolicyId() { return targetPolicyId; }
    public String getTargetState() { return targetState; }
    public String getReason() { return reason; }
    public String getCorrelationId() { return correlationId; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        PolicyDecisionDto that = (PolicyDecisionDto) o;
        return Objects.equals(targetPolicyId, that.targetPolicyId) &&
               Objects.equals(targetState, that.targetState) &&
               Objects.equals(reason, that.reason) &&
               Objects.equals(correlationId, that.correlationId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(targetPolicyId, targetState, reason, correlationId);
    }
}

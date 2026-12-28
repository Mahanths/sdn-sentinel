package org.sdnsentinel.security.service.demo;

import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.VerificationService;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable execution context passed to a DemoScenario during simulation run.
 * Provides clean access to required domain orchestration and verification services.
 */
public final class DemoExecutionContext implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String scenarioId;
    private final String operator;
    private final String idempotencyKey;
    private final transient Object coordinator;
    private final transient EnforcementService enforcementService;
    private final transient VerificationService verificationService;
    private final transient AuditService auditService;

    public DemoExecutionContext(String scenarioId,
                                String operator,
                                String idempotencyKey,
                                Object coordinator,
                                EnforcementService enforcementService,
                                VerificationService verificationService,
                                AuditService auditService) {
        this.scenarioId = Objects.requireNonNull(scenarioId, "scenarioId cannot be null");
        this.operator = Objects.requireNonNull(operator, "operator cannot be null");
        this.idempotencyKey = Objects.requireNonNull(idempotencyKey, "idempotencyKey cannot be null");
        this.coordinator = coordinator != null ? coordinator : new Object();
        this.enforcementService = Objects.requireNonNull(enforcementService, "enforcementService cannot be null");
        this.verificationService = Objects.requireNonNull(verificationService, "verificationService cannot be null");
        this.auditService = Objects.requireNonNull(auditService, "auditService cannot be null");
    }

    public String getScenarioId() {
        return scenarioId;
    }

    public String getOperator() {
        return operator;
    }

    public String getIdempotencyKey() {
        return idempotencyKey;
    }

    public Object getCoordinator() {
        return coordinator;
    }

    public EnforcementService getEnforcementService() {
        return enforcementService;
    }

    public VerificationService getVerificationService() {
        return verificationService;
    }

    public AuditService getAuditService() {
        return auditService;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DemoExecutionContext)) return false;
        DemoExecutionContext that = (DemoExecutionContext) o;
        return Objects.equals(scenarioId, that.scenarioId) &&
                Objects.equals(operator, that.operator) &&
                Objects.equals(idempotencyKey, that.idempotencyKey);
    }

    @Override
    public int hashCode() {
        return Objects.hash(scenarioId, operator, idempotencyKey);
    }

    @Override
    public String toString() {
        return "DemoExecutionContext{" +
                "scenarioId='" + scenarioId + '\'' +
                ", operator='" + operator + '\'' +
                ", idempotencyKey='" + idempotencyKey + '\'' +
                '}';
    }
}

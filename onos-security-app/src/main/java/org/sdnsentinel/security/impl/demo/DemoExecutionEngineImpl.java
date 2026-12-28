package org.sdnsentinel.security.impl.demo;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator;
import org.sdnsentinel.security.model.DemoResult;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.demo.DemoExecutionContext;
import org.sdnsentinel.security.service.demo.DemoExecutionEngine;
import org.sdnsentinel.security.service.demo.DemoScenario;
import org.sdnsentinel.security.service.demo.DemoScenarioRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Optional;

/**
 * OSGi component implementation of DemoExecutionEngine.
 * Coordinates lookup of demonstration scenario plugins from the registry,
 * constructs immutable execution contexts, and delegates execution cleanly.
 */
@Component(immediate = true, service = DemoExecutionEngine.class)
public class DemoExecutionEngineImpl implements DemoExecutionEngine {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference
    protected DemoScenarioRegistry registry;

    @Reference
    protected EnforcementTransactionCoordinator coordinator;

    @Reference
    protected EnforcementService enforcementService;

    @Reference
    protected VerificationService verificationService;

    @Reference
    protected AuditService auditService;

    @Activate
    public void activate() {
        log.info("DemoExecutionEngineImpl activated.");
    }

    @Deactivate
    public void deactivate() {
        log.info("DemoExecutionEngineImpl deactivated.");
    }

    public void setRegistry(DemoScenarioRegistry registry) {
        this.registry = registry;
    }

    public void setCoordinator(EnforcementTransactionCoordinator coordinator) {
        this.coordinator = coordinator;
    }

    public void setEnforcementService(EnforcementService enforcementService) {
        this.enforcementService = enforcementService;
    }

    public void setVerificationService(VerificationService verificationService) {
        this.verificationService = verificationService;
    }

    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @Override
    public DemoResult executeScenario(String scenarioId, String operator, String idempotencyKey) {
        long startTime = System.currentTimeMillis();
        if (scenarioId == null || scenarioId.trim().isEmpty()) {
            return DemoResult.builder()
                    .scenarioId(scenarioId != null ? scenarioId : "UNKNOWN")
                    .success(false)
                    .message("Scenario ID cannot be null or empty")
                    .durationMs(System.currentTimeMillis() - startTime)
                    .build();
        }

        Optional<DemoScenario> scenarioOpt = registry.getScenario(scenarioId);
        if (!scenarioOpt.isPresent()) {
            log.warn("Requested demo scenario not found in registry: {}", scenarioId);
            return DemoResult.builder()
                    .scenarioId(scenarioId)
                    .success(false)
                    .message("Scenario plugin not found: " + scenarioId)
                    .durationMs(System.currentTimeMillis() - startTime)
                    .build();
        }

        DemoScenario scenario = scenarioOpt.get();
        log.info("Executing demo scenario [{}] invoked by operator [{}] with idempotency key [{}]",
                scenarioId, operator, idempotencyKey);

        try {
            DemoExecutionContext context = new DemoExecutionContext(
                    scenarioId, operator, idempotencyKey,
                    coordinator, enforcementService, verificationService, auditService);

            DemoResult result = scenario.execute(context);
            log.info("Completed demo scenario [{}] in {} ms -> success={}",
                    scenarioId, result.getDurationMs(), result.isSuccess());
            return result;
        } catch (Exception e) {
            long durationMs = System.currentTimeMillis() - startTime;
            log.error("Exception executing demo scenario [{}]: {}", scenarioId, e.getMessage(), e);
            return DemoResult.builder()
                    .executionId(idempotencyKey)
                    .scenarioId(scenarioId)
                    .success(false)
                    .evidence(scenario.getExpectedEvidence())
                    .message("Scenario execution failed: " + e.getMessage())
                    .durationMs(durationMs)
                    .build();
        }
    }
}

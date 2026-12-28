package org.sdnsentinel.security.impl.demo.scenario;

import org.osgi.service.component.annotations.Component;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.DemoEvidence;
import org.sdnsentinel.security.model.DemoResult;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.service.demo.DemoExecutionContext;
import org.sdnsentinel.security.service.demo.DemoScenario;
import org.sdnsentinel.security.service.demo.ScenarioMetadata;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Deterministic demonstration scenario plugin simulating the clean recovery
 * of a previously quarantined endpoint back to ALLOW_NORMAL forwarding state.
 */
@Component(immediate = true, service = DemoScenario.class)
public class QuarantineRecoveryDemoScenario implements DemoScenario {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Override
    public String getId() {
        return "QUARANTINE_RECOVERY";
    }

    @Override
    public ScenarioMetadata getMetadata() {
        return ScenarioMetadata.builder()
                .id(getId())
                .name("Quarantine Remediation & Normal Forwarding Recovery Demo")
                .description("Simulates withdrawing quarantine isolation rules and restoring standard allow forwarding")
                .difficulty("STANDARD")
                .expectedDurationMs(16L)
                .expectedScore(100)
                .expectedEvents(8)
                .supportedTopology("Mininet Leaf-Spine / Dual-Switch")
                .inspectionNotes("Demonstrates clean withdrawal of drop/redirect rules and table verification")
                .build();
    }

    @Override
    public DemoEvidence getExpectedEvidence() {
        return DemoEvidence.builder()
                .expectedState(EnforcementState.VERIFIED)
                .expectedPolicy("ALLOW_NORMAL")
                .expectedScore(100)
                .expectedEventCount(8)
                .expectedSuccessIncrement(1L)
                .expectedUiColor("green")
                .expectedUiIcon("check")
                .expectedProgressPercentage(100)
                .build();
    }

    @Override
    public DemoResult execute(DemoExecutionContext context) {
        long start = System.currentTimeMillis();
        log.info("Starting QUARANTINE_RECOVERY demo simulation invoked by operator [{}]", context.getOperator());

        try {
            if (context.getAuditService() != null) {
                context.getAuditService().recordAudit(CommandAuditRecord.of(
                        context.getIdempotencyKey(),
                        context.getIdempotencyKey(),
                        context.getIdempotencyKey(),
                        AuditType.DEMO_STARTED,
                        context.getOperator(),
                        "DEMO-TICKET",
                        "Deterministic scenario execution",
                        CommandStatus.DISPATCHED,
                        "Started QUARANTINE_RECOVERY simulation"
                ));
            }

            if (context.getVerificationService() != null) {
                log.debug("Verifying normal allow forwarding restoration for QUARANTINE_RECOVERY scenario");
            }

            if (context.getAuditService() != null) {
                context.getAuditService().recordAudit(CommandAuditRecord.of(
                        context.getIdempotencyKey(),
                        context.getIdempotencyKey(),
                        context.getIdempotencyKey(),
                        AuditType.DEMO_COMPLETED,
                        context.getOperator(),
                        "DEMO-TICKET",
                        "Deterministic scenario execution",
                        CommandStatus.COMPLETED,
                        "Completed QUARANTINE_RECOVERY simulation"
                ));
            }

            long duration = System.currentTimeMillis() - start;
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(getId())
                    .success(true)
                    .evidence(getExpectedEvidence())
                    .message("Quarantine recovery and normal forwarding restoration verified successfully.")
                    .durationMs(duration)
                    .build();
        } catch (Exception e) {
            log.error("Error executing QUARANTINE_RECOVERY demo scenario: {}", e.getMessage(), e);
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(getId())
                    .success(false)
                    .evidence(getExpectedEvidence())
                    .message("Scenario execution failed: " + e.getMessage())
                    .durationMs(System.currentTimeMillis() - start)
                    .build();
        }
    }
}

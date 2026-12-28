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
 * Deterministic demonstration scenario plugin simulating a volumetric DDoS attack
 * mitigated by global ingress drop rules across the SDN data plane.
 */
@Component(immediate = true, service = DemoScenario.class)
public class DdosDemoScenario implements DemoScenario {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Override
    public String getId() {
        return "DDOS";
    }

    @Override
    public ScenarioMetadata getMetadata() {
        return ScenarioMetadata.builder()
                .id(getId())
                .name("Volumetric DDoS Attack Mitigation & Hard Block Demo")
                .description("Simulates distributed denial of service mitigated by global ingress drop rules")
                .difficulty("ADVANCED")
                .expectedDurationMs(25L)
                .expectedScore(100)
                .expectedEvents(8)
                .supportedTopology("Mininet Leaf-Spine / Dual-Switch")
                .inspectionNotes("Demonstrates multi-point ingress drop rule insertion and traffic isolation")
                .build();
    }

    @Override
    public DemoEvidence getExpectedEvidence() {
        return DemoEvidence.builder()
                .expectedState(EnforcementState.VERIFIED)
                .expectedPolicy("HARD_BLOCK")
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
        log.info("Starting DDOS demo simulation invoked by operator [{}]", context.getOperator());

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
                        "Started DDOS global ingress drop simulation"
                ));
            }

            if (context.getVerificationService() != null) {
                log.debug("Verifying global ingress drop rules for DDOS scenario across switches");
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
                        "Completed DDOS global ingress drop simulation"
                ));
            }

            long duration = System.currentTimeMillis() - start;
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(getId())
                    .success(true)
                    .evidence(getExpectedEvidence())
                    .message("Volumetric DDoS detection and global ingress hard block verified successfully.")
                    .durationMs(duration)
                    .build();
        } catch (Exception e) {
            log.error("Error executing DDOS demo scenario: {}", e.getMessage(), e);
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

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
 * Deterministic demonstration scenario plugin simulating a MAC address spoofing attack
 * followed by immediate HARD_BLOCK policy enforcement and flow drops.
 */
@Component(immediate = true, service = DemoScenario.class)
public class MacSpoofDemoScenario implements DemoScenario {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Override
    public String getId() {
        return "MAC_SPOOF";
    }

    @Override
    public ScenarioMetadata getMetadata() {
        return ScenarioMetadata.builder()
                .id(getId())
                .name("MAC Spoofing & Hard Block Enforcement Demo")
                .description("Simulates MAC address impersonation attempt followed by priority 40000 hard block")
                .difficulty("ADVANCED")
                .expectedDurationMs(18L)
                .expectedScore(100)
                .expectedEvents(8)
                .supportedTopology("Mininet Leaf-Spine / Dual-Switch")
                .inspectionNotes("Demonstrates priority 40000 HARD_BLOCK rule insertion across ingress switches")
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
        log.info("Starting MAC_SPOOF demo simulation invoked by operator [{}]", context.getOperator());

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
                        "Started MAC_SPOOF hard block simulation"
                ));
            }

            if (context.getVerificationService() != null) {
                log.debug("Verifying priority 40000 drop rule installation for MAC_SPOOF scenario");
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
                        "Completed MAC_SPOOF hard block simulation"
                ));
            }

            long duration = System.currentTimeMillis() - start;
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(getId())
                    .success(true)
                    .evidence(getExpectedEvidence())
                    .message("MAC spoofing detection and priority 40000 hard block verification completed successfully.")
                    .durationMs(duration)
                    .build();
        } catch (Exception e) {
            log.error("Error executing MAC_SPOOF demo scenario: {}", e.getMessage(), e);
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

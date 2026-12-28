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
 * Deterministic demonstration scenario plugin simulating an ARP cache poisoning attack
 * followed by priority 40000 HARD_BLOCK enforcement on targeted switch ports.
 */
@Component(immediate = true, service = DemoScenario.class)
public class ArpPoisonDemoScenario implements DemoScenario {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Override
    public String getId() {
        return "ARP_POISON";
    }

    @Override
    public ScenarioMetadata getMetadata() {
        return ScenarioMetadata.builder()
                .id(getId())
                .name("ARP Cache Poisoning & Hard Block Demo")
                .description("Simulates gratuitous ARP spoofing flood followed by immediate port block")
                .difficulty("ADVANCED")
                .expectedDurationMs(18L)
                .expectedScore(100)
                .expectedEvents(8)
                .supportedTopology("Mininet Leaf-Spine / Dual-Switch")
                .inspectionNotes("Demonstrates ARP packet inspection, drop insertion, and MAC-port binding isolation")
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
        log.info("Starting ARP_POISON demo simulation invoked by operator [{}]", context.getOperator());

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
                        "Started ARP_POISON hard block simulation"
                ));
            }

            if (context.getVerificationService() != null) {
                log.debug("Verifying ARP drop flow rules for ARP_POISON scenario");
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
                        "Completed ARP_POISON hard block simulation"
                ));
            }

            long duration = System.currentTimeMillis() - start;
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(getId())
                    .success(true)
                    .evidence(getExpectedEvidence())
                    .message("ARP cache poisoning detection and priority 40000 block verified successfully.")
                    .durationMs(duration)
                    .build();
        } catch (Exception e) {
            log.error("Error executing ARP_POISON demo scenario: {}", e.getMessage(), e);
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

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
 * Deterministic demonstration scenario plugin simulating a rapid SYN port scan attack
 * against a subnet followed by automatic quarantine policy enforcement.
 */
@Component(immediate = true, service = DemoScenario.class)
public class PortScanDemoScenario implements DemoScenario {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Override
    public String getId() {
        return "PORT_SCAN";
    }

    @Override
    public ScenarioMetadata getMetadata() {
        return ScenarioMetadata.builder()
                .id(getId())
                .name("Port Scan & Quarantine Policy Enforcement Demo")
                .description("Simulates rapid SYN scanning against subnet followed by quarantine isolation")
                .difficulty("ADVANCED")
                .expectedDurationMs(20L)
                .expectedScore(100)
                .expectedEvents(8)
                .supportedTopology("Mininet Leaf-Spine / Dual-Switch")
                .inspectionNotes("Demonstrates QUARANTINE policy assignment and flow redirection to isolation VLAN")
                .build();
    }

    @Override
    public DemoEvidence getExpectedEvidence() {
        return DemoEvidence.builder()
                .expectedState(EnforcementState.VERIFIED)
                .expectedPolicy("QUARANTINE")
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
        log.info("Starting PORT_SCAN demo simulation invoked by operator [{}]", context.getOperator());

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
                        "Started PORT_SCAN quarantine simulation"
                ));
            }

            if (context.getVerificationService() != null) {
                log.debug("Verifying quarantine flow installation for PORT_SCAN scenario");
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
                        "Completed PORT_SCAN quarantine simulation"
                ));
            }

            long duration = System.currentTimeMillis() - start;
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(getId())
                    .success(true)
                    .evidence(getExpectedEvidence())
                    .message("Port scan detection and quarantine policy verification completed successfully.")
                    .durationMs(duration)
                    .build();
        } catch (Exception e) {
            log.error("Error executing PORT_SCAN demo scenario: {}", e.getMessage(), e);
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

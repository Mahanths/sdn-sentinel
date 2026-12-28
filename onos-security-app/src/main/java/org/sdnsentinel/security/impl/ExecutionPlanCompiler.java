package org.sdnsentinel.security.impl;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.ExecutionStep;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyDecision;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure domain compiler that translates PolicyDecisions into immutable ExecutionPlans.
 * Contains ZERO ONOS service imports or data plane logic (`Rule 5.2` / `ADR Lock`).
 */
public class ExecutionPlanCompiler {

    private final AtomicLong planCounter = new AtomicLong(1);

    /**
     * Compiles an immutable ExecutionPlan given an enforcement context envelope.
     *
     * @param context active enforcement context containing target decision and host snapshot
     * @return compiled immutable ExecutionPlan (`V1`, `V2`, etc.)
     */
    public ExecutionPlan compile(EnforcementContext context) {
        if (context == null || context.getDecision() == null) {
            throw new IllegalArgumentException("Cannot compile ExecutionPlan from null context or decision");
        }
        return compile(context.getHost(), context.getDecision(), context.getCorrelationId());
    }

    /**
     * Compiles an immutable ExecutionPlan given host record, policy decision, and correlation ID.
     *
     * @param host target endpoint snapshot
     * @param decision target policy decision
     * @param correlationId transaction tracking correlation ID
     * @return compiled immutable ExecutionPlan
     */
    public ExecutionPlan compile(HostSecurityRecord host, PolicyDecision decision, String correlationId) {
        if (decision == null || decision.getMacAddress() == null) {
            throw new IllegalArgumentException("PolicyDecision and target MAC cannot be null");
        }

        String mac = decision.getMacAddress();
        String deviceId = (host != null && host.getSwitchId() != null && !"Unknown".equals(host.getSwitchId())) ? host.getSwitchId() : "of:0000000000000001";
        String planId = "PLAN-v" + planCounter.getAndIncrement() + "-" + UUID.randomUUID().toString().substring(0, 8);

        List<ExecutionStep> cleanupSteps = new ArrayList<>();
        List<ExecutionStep> installSteps = new ArrayList<>();

        // Always compile clean withdrawal/cleanup steps targeting prior security rules
        Map<String, String> cleanupParams = new HashMap<>();
        cleanupParams.put("mac", mac);
        cleanupParams.put("deviceId", deviceId);
        cleanupParams.put("reason", "pre-execution cleanup or policy shift");

        ExecutionStep removeFlowStep = new ExecutionStep(
                planId + "-CLEAN-FLOW",
                ExecutionStep.StepType.REMOVE_FLOW,
                mac,
                cleanupParams,
                null
        );
        cleanupSteps.add(removeFlowStep);

        ExecutionStep removeMeterStep = new ExecutionStep(
                planId + "-CLEAN-METER",
                ExecutionStep.StepType.REMOVE_METER,
                mac,
                cleanupParams,
                null
        );
        cleanupSteps.add(removeMeterStep);

        ActionProfile profile = decision.getActionProfile() != null ? decision.getActionProfile() : ActionProfile.ALLOW_NORMAL;
        MeterProfile meterProfile = decision.getMeterProfile();

        // Compile install steps based strictly on ActionProfile
        if (profile != ActionProfile.ALLOW_NORMAL) {
            if (profile.name().startsWith("RATE_LIMIT_")) {
                // Rate limiting requires creating a meter first, then attaching flow
                Map<String, String> meterParams = new HashMap<>();
                meterParams.put("mac", mac);
                meterParams.put("deviceId", deviceId);
                meterParams.put("meterProfile", meterProfile != null ? meterProfile.name() : "MEDIUM");

                ExecutionStep undoMeterStep = new ExecutionStep(
                        planId + "-UNDO-METER",
                        ExecutionStep.StepType.REMOVE_METER,
                        mac,
                        meterParams,
                        null
                );

                ExecutionStep createMeterStep = new ExecutionStep(
                        planId + "-INSTALL-METER",
                        ExecutionStep.StepType.CREATE_METER,
                        mac,
                        meterParams,
                        undoMeterStep
                );
                installSteps.add(createMeterStep);
            }

            Map<String, String> flowParams = new HashMap<>();
            flowParams.put("mac", mac);
            flowParams.put("deviceId", deviceId);
            flowParams.put("actionProfile", profile.name());
            flowParams.put("priority", String.valueOf(resolvePriority(profile)));
            if (profile.name().startsWith("RATE_LIMIT_")) {
                flowParams.put("meterProfile", meterProfile != null ? meterProfile.name() : "MEDIUM");
            }

            ExecutionStep undoFlowStep = new ExecutionStep(
                    planId + "-UNDO-FLOW",
                    ExecutionStep.StepType.REMOVE_FLOW,
                    mac,
                    flowParams,
                    null
            );

            ExecutionStep installFlowStep = new ExecutionStep(
                    planId + "-INSTALL-FLOW",
                    ExecutionStep.StepType.INSTALL_FLOW,
                    mac,
                    flowParams,
                    undoFlowStep
            );
            installSteps.add(installFlowStep);
        }

        // Construct 9-argument Policy object matching exact domain constructor
        Policy policy = new Policy(
                decision.getPolicyId(),
                1,
                decision.getTargetState(),
                profile,
                meterProfile,
                0.0f,
                100.0f,
                System.currentTimeMillis(),
                "Stage 5 Enforcement Policy"
        );

        return new ExecutionPlan(
                planId,
                correlationId != null ? correlationId : UUID.randomUUID().toString(),
                policy,
                cleanupSteps,
                installSteps,
                true
        );
    }

    private int resolvePriority(ActionProfile profile) {
        if (profile == null) {
            return 30000;
        }
        switch (profile) {
            case EMERGENCY_BLOCK:
                return 40000;
            case HARD_BLOCK:
                return 40000;
            case SOFT_BLOCK:
                return 40000;
            case QUARANTINE:
            case TOTAL_ISOLATION:
                return 40000;
            case RATE_LIMIT_LOW:
            case RATE_LIMIT_MEDIUM:
            case RATE_LIMIT_HIGH:
                return 32000;
            case OBSERVATION:
            default:
                return 30000;
        }
    }
}

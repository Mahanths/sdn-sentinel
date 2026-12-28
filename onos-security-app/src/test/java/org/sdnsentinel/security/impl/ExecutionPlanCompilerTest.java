package org.sdnsentinel.security.impl;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.ExecutionStep;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying pure domain plan compilation by ExecutionPlanCompiler.
 */
public class ExecutionPlanCompilerTest {

    private ExecutionPlanCompiler compiler;

    @Before
    public void setUp() {
        compiler = new ExecutionPlanCompiler();
    }

    private HostSecurityRecord createHost(String mac, String switchId) {
        HostLocationContext context = HostLocationContext.of(HostKey.of(mac, "NONE"), "10.0.0.50", switchId, "1");
        return new HostSecurityRecord(context);
    }

    private PolicyDecision createDecision(String mac, ActionProfile actionProfile, MeterProfile meterProfile) {
        return new PolicyDecision(
                mac,
                "10",
                "POL-TEST",
                SecurityState.ISOLATED,
                actionProfile,
                meterProfile,
                "Test compilation",
                true,
                System.currentTimeMillis()
        );
    }

    @Test
    public void testCompileQuarantinePlan() {
        HostSecurityRecord host = createHost("00:11:22:33:44:55", "of:0000000000000001");
        PolicyDecision decision = createDecision("00:11:22:33:44:55", ActionProfile.QUARANTINE, null);
        EnforcementContext context = EnforcementContext.create(host, decision, "COR-101");

        ExecutionPlan plan = compiler.compile(context);

        assertNotNull(plan);
        assertTrue(plan.getPlanId().startsWith("PLAN-v"));
        assertEquals("COR-101", plan.getTransactionId());
        assertEquals(2, plan.getCleanupSteps().size()); // REMOVE_FLOW and REMOVE_METER
        assertEquals(1, plan.getInstallSteps().size()); // INSTALL_FLOW

        ExecutionStep installStep = plan.getInstallSteps().get(0);
        assertEquals(ExecutionStep.StepType.INSTALL_FLOW, installStep.getType());
        assertEquals("00:11:22:33:44:55", installStep.getTargetIdentifier());
        assertEquals("QUARANTINE", installStep.getParameters().get("actionProfile"));
        assertEquals(String.valueOf(SecurityConstants.PRIORITY_ISOLATE), installStep.getParameters().get("priority"));
        assertNotNull(installStep.getUndoStep());
        assertEquals(ExecutionStep.StepType.REMOVE_FLOW, installStep.getUndoStep().getType());
    }

    @Test
    public void testCompileRateLimitPlan() {
        HostSecurityRecord host = createHost("AA:BB:CC:DD:EE:FF", "of:0000000000000002");
        PolicyDecision decision = createDecision("AA:BB:CC:DD:EE:FF", ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM);

        ExecutionPlan plan = compiler.compile(host, decision, "COR-102");

        assertNotNull(plan);
        assertEquals(2, plan.getInstallSteps().size()); // CREATE_METER followed by INSTALL_FLOW

        ExecutionStep meterStep = plan.getInstallSteps().get(0);
        assertEquals(ExecutionStep.StepType.CREATE_METER, meterStep.getType());
        assertEquals("MEDIUM", meterStep.getParameters().get("meterProfile"));

        ExecutionStep flowStep = plan.getInstallSteps().get(1);
        assertEquals(ExecutionStep.StepType.INSTALL_FLOW, flowStep.getType());
        assertEquals("RATE_LIMIT_MEDIUM", flowStep.getParameters().get("actionProfile"));
    }

    @Test
    public void testCompileAllowNormalPlan() {
        HostSecurityRecord host = createHost("11:22:33:44:55:66", "of:0000000000000001");
        PolicyDecision decision = createDecision("11:22:33:44:55:66", ActionProfile.ALLOW_NORMAL, null);

        ExecutionPlan plan = compiler.compile(host, decision, "COR-103");

        assertNotNull(plan);
        assertEquals(2, plan.getCleanupSteps().size());
        assertEquals(0, plan.getInstallSteps().size()); // Pure cleanup for ALLOW_NORMAL
    }
}

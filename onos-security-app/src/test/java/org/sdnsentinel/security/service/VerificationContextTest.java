package org.sdnsentinel.security.service;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link VerificationContext} immutability and default fallbacks.
 */
public class VerificationContextTest {

    @Test
    public void testContextCreationAndDefaults() {
        Set<String> flows = new HashSet<>();
        flows.add("f1");
        flows.add("f2");

        VerificationContext ctx = VerificationContext.of("VER-01", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-ISOLATE", ActionProfile.HARD_BLOCK, MeterProfile.LOW, flows, Collections.emptySet());

        assertEquals("VER-01", ctx.getVerificationId());
        assertEquals("00:11:22:33:44:55", ctx.getHostMac());
        assertEquals("of:0000000000000001", ctx.getDeviceId());
        assertEquals("POL-ISOLATE", ctx.getPolicyId());
        assertEquals(ActionProfile.HARD_BLOCK, ctx.getActionProfile());
        assertEquals(MeterProfile.LOW, ctx.getMeterProfile());
        assertEquals(2, ctx.getExpectedFlowIds().size());
        assertTrue(ctx.getExpectedFlowIds().contains("f1"));
        assertNotNull(ctx.getExpectedMeterIds());
        assertTrue(ctx.getExpectedMeterIds().isEmpty());
    }

    @Test(expected = UnsupportedOperationException.class)
    public void testImmutabilityOfExpectedFlows() {
        Set<String> flows = new HashSet<>();
        flows.add("f1");
        VerificationContext ctx = VerificationContext.of("VER-02", "00:11:22:33:44:55", null, null, null, null, flows, null);
        ctx.getExpectedFlowIds().add("illegal-add");
    }
}

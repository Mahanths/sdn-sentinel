package org.sdnsentinel.security.service.verifier;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link PolicyVerifier} semantic alignment and mismatch detection.
 */
public class PolicyVerifierTest {

    @Test
    public void testPolicyMatch() {
        PolicyVerifier verifier = new PolicyVerifier();
        Set<String> flows = new HashSet<>();
        flows.add("flow-1");
        VerificationContext ctx = VerificationContext.of("V-1", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW, flows, Collections.emptySet());

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(PolicyVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.MATCH, ev.getStatus());
        assertTrue(ev.isPassing());
    }

    @Test
    public void testPolicyMismatchDrift() {
        PolicyVerifier verifier = new PolicyVerifier();
        VerificationContext ctx = VerificationContext.of("V-2", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW, Collections.emptySet(), Collections.emptySet());

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(PolicyVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.DRIFT, ev.getStatus());
        assertEquals(10, ev.getScore());
        assertFalse(ev.isPassing());
    }
}

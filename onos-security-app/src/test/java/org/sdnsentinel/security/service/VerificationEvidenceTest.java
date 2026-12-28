package org.sdnsentinel.security.service;

import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link VerificationEvidence} creation, derivation of confidence scores, and pass/fail states.
 */
public class VerificationEvidenceTest {

    @Test
    public void testMatchEvidence() {
        VerificationEvidence evidence = VerificationEvidence.match("FlowVerifier", 12, "Table 100 verified 2 flows");
        assertEquals("FlowVerifier", evidence.getVerifierName());
        assertEquals(VerificationConfidence.MATCH, evidence.getStatus());
        assertEquals(100, evidence.getScore());
        assertEquals(12, evidence.getDurationMs());
        assertTrue(evidence.isPassing());
        assertFalse(evidence.isHardFailure());
    }

    @Test
    public void testFailureEvidence() {
        VerificationEvidence evidence = VerificationEvidence.failure("DeviceVerifier", VerificationConfidence.UNREACHABLE,
                "Switch of:0000000000000001 offline", 5, "DeviceService reports unavailable");
        assertEquals("DeviceVerifier", evidence.getVerifierName());
        assertEquals(VerificationConfidence.UNREACHABLE, evidence.getStatus());
        assertEquals(20, evidence.getScore());
        assertEquals("Switch of:0000000000000001 offline", evidence.getReason());
        assertFalse(evidence.isPassing());
        assertTrue(evidence.isHardFailure());
    }

    @Test
    public void testEquality() {
        VerificationEvidence e1 = VerificationEvidence.of("FlowVerifier", VerificationConfidence.MATCH, "ok", 10, "details");
        VerificationEvidence e2 = VerificationEvidence.of("FlowVerifier", VerificationConfidence.MATCH, "ok", 10, "details");
        assertEquals(e1, e2);
        assertEquals(e1.hashCode(), e2.hashCode());
    }
}

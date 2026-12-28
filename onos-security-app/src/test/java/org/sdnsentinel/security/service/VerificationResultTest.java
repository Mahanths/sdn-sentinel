package org.sdnsentinel.security.service;

import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link VerificationResult} hierarchical aggregation, score calculation, and short-circuit precedence.
 */
public class VerificationResultTest {

    @Test
    public void testCompositeSuccess() {
        VerificationEvidence dev = VerificationEvidence.match("DeviceVerifier", 2, "ok");
        VerificationEvidence flow = VerificationEvidence.match("FlowVerifier", 4, "ok");
        VerificationEvidence meter = VerificationEvidence.match("MeterVerifier", 3, "ok");
        VerificationEvidence pol = VerificationEvidence.match("PolicyVerifier", 3, "ok");
        VerificationEvidence cons = VerificationEvidence.match("ConsistencyVerifier", 2, "ok");
        VerificationEvidence drift = VerificationEvidence.match("DriftVerifier", 3, "ok");

        VerificationResult result = VerificationResult.composite(dev, flow, meter, pol, cons, drift, 17);
        assertEquals(VerificationConfidence.MATCH, result.getOverallStatus());
        assertEquals(100, result.getOverallScore());
        assertEquals(17, result.getTotalDurationMs());
        assertTrue(result.isPassing());
    }

    @Test
    public void testCompositeHardFailurePrecedence() {
        VerificationEvidence dev = VerificationEvidence.failure("DeviceVerifier", VerificationConfidence.UNREACHABLE, "Device offline", 5, "details");
        VerificationEvidence flow = VerificationEvidence.match("FlowVerifier", 4, "ok");

        VerificationResult result = VerificationResult.composite(dev, flow, null, null, null, null, 9);
        assertEquals(VerificationConfidence.UNREACHABLE, result.getOverallStatus());
        assertEquals(20, result.getOverallScore());
        assertFalse(result.isPassing());
    }

    @Test
    public void testHelperSuccess() {
        VerificationResult result = VerificationResult.success(12);
        assertEquals(VerificationConfidence.MATCH, result.getOverallStatus());
        assertEquals(100, result.getOverallScore());
        assertTrue(result.isPassing());
    }
}

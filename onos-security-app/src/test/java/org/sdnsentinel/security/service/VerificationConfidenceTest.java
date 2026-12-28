package org.sdnsentinel.security.service;

import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link VerificationConfidence} scoring and classification boundaries.
 */
public class VerificationConfidenceTest {

    @Test
    public void testScoreMappings() {
        assertEquals(100, VerificationConfidence.MATCH.getScore());
        assertEquals(80, VerificationConfidence.PARTIAL_MATCH.getScore());
        assertEquals(60, VerificationConfidence.WARNING.getScore());
        assertEquals(40, VerificationConfidence.UNKNOWN.getScore());
        assertEquals(20, VerificationConfidence.UNREACHABLE.getScore());
        assertEquals(10, VerificationConfidence.DRIFT.getScore());
        assertEquals(0, VerificationConfidence.FAIL.getScore());
    }

    @Test
    public void testPassingClassifications() {
        assertTrue(VerificationConfidence.MATCH.isPassing());
        assertTrue(VerificationConfidence.PARTIAL_MATCH.isPassing());
        assertTrue(VerificationConfidence.WARNING.isPassing());

        assertFalse(VerificationConfidence.UNKNOWN.isPassing());
        assertFalse(VerificationConfidence.UNREACHABLE.isPassing());
        assertFalse(VerificationConfidence.DRIFT.isPassing());
        assertFalse(VerificationConfidence.FAIL.isPassing());
    }

    @Test
    public void testHardFailureClassifications() {
        assertTrue(VerificationConfidence.UNREACHABLE.isHardFailure());
        assertTrue(VerificationConfidence.FAIL.isHardFailure());
        assertTrue(VerificationConfidence.DRIFT.isHardFailure());

        assertFalse(VerificationConfidence.MATCH.isHardFailure());
        assertFalse(VerificationConfidence.PARTIAL_MATCH.isHardFailure());
        assertFalse(VerificationConfidence.WARNING.isHardFailure());
        assertFalse(VerificationConfidence.UNKNOWN.isHardFailure());
    }
}

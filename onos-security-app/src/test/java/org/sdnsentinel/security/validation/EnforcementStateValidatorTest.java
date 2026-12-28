package org.sdnsentinel.security.validation;

import org.junit.Test;
import org.sdnsentinel.security.model.EnforcementState;

import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementStateValidator} edges and query helpers.
 */
public class EnforcementStateValidatorTest {

    @Test
    public void testValidTransitionPaths() {
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.NEW, EnforcementState.POLICY_ASSIGNED));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.POLICY_ASSIGNED, EnforcementState.PLAN_COMPILED));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.PLAN_COMPILED, EnforcementState.VALIDATED));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.VALIDATED, EnforcementState.QUEUED));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.QUEUED, EnforcementState.PENDING_INSTALL));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.PENDING_INSTALL, EnforcementState.INSTALLING));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.INSTALLING, EnforcementState.INSTALLED));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.INSTALLED, EnforcementState.VERIFYING));
        assertTrue(EnforcementStateValidator.isValidTransition(EnforcementState.VERIFYING, EnforcementState.VERIFIED));
    }

    @Test
    public void testQueryHelpers() {
        assertTrue(EnforcementStateValidator.isTerminal(EnforcementState.VERIFIED));
        assertTrue(EnforcementStateValidator.isTerminal(EnforcementState.CANCELLED));
        assertFalse(EnforcementStateValidator.isTerminal(EnforcementState.INSTALLING));

        assertTrue(EnforcementStateValidator.isRecoverable(EnforcementState.FAILED));
        assertTrue(EnforcementStateValidator.isRecoverable(EnforcementState.FAILED_TIMEOUT));
        assertFalse(EnforcementStateValidator.isRecoverable(EnforcementState.VERIFIED));

        assertTrue(EnforcementStateValidator.canRetry(EnforcementState.FAILED));
        assertTrue(EnforcementStateValidator.canRetry(EnforcementState.VERIFYING));
        assertFalse(EnforcementStateValidator.canRetry(EnforcementState.NEW));

        assertTrue(EnforcementStateValidator.requiresRollback(EnforcementState.FAILED));
        assertTrue(EnforcementStateValidator.requiresRollback(EnforcementState.RETRY_PENDING));
        assertFalse(EnforcementStateValidator.requiresRollback(EnforcementState.VERIFIED));

        Set<EnforcementState> nextFromNew = EnforcementStateValidator.allowedNextStates(EnforcementState.NEW);
        assertTrue(nextFromNew.contains(EnforcementState.POLICY_ASSIGNED));
        assertTrue(nextFromNew.contains(EnforcementState.QUEUED));
    }

    @Test
    public void testIllegalJumpsStrictlyRejected() {
        assertFalse("NEW to INSTALLED must be rejected", EnforcementStateValidator.isValidTransition(EnforcementState.NEW, EnforcementState.INSTALLED));
        assertFalse("NEW to VERIFIED must be rejected", EnforcementStateValidator.isValidTransition(EnforcementState.NEW, EnforcementState.VERIFIED));
        assertFalse("VERIFIED to INSTALLING must be rejected", EnforcementStateValidator.isValidTransition(EnforcementState.VERIFIED, EnforcementState.INSTALLING));
    }

    @Test(expected = IllegalStateException.class)
    public void testRequireValidTransitionThrowsExceptionOnIllegalEdge() {
        EnforcementStateValidator.requireValidTransition(EnforcementState.NEW, EnforcementState.VERIFIED);
    }
}

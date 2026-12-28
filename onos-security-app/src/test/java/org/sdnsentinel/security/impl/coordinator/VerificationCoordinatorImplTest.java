package org.sdnsentinel.security.impl.coordinator;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.CompositeVerificationEngine;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationResult;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

/**
 * Unit tests verifying {@link VerificationCoordinatorImpl} transition bridging.
 */
public class VerificationCoordinatorImplTest {

    private static class MockCompositeEngine implements CompositeVerificationEngine {
        private final VerificationResult resultToReturn;
        MockCompositeEngine(VerificationResult resultToReturn) {
            this.resultToReturn = resultToReturn;
        }

        @Override
        public VerificationResult verify(VerificationContext context) {
            return resultToReturn;
        }
    }

    @Test
    public void testSuccessfulVerificationBridge() {
        VerificationCoordinatorImpl coordinator = new VerificationCoordinatorImpl();
        coordinator.setVerificationEngine(new MockCompositeEngine(VerificationResult.success(10)));

        EnforcementTransactionRecord initial = EnforcementTransactionRecord.initial(
                "TX-VER-1", "TX-VER-1", "00:11:22:33:44:55", "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW
        ).transitionTo(EnforcementState.INSTALLED, "Installed ok");

        EnforcementTransactionRecord verified = coordinator.verify(initial, EnforcementTimeoutConfig.defaults());
        assertNotNull(verified);
        assertEquals(EnforcementState.VERIFIED, verified.getCurrentState());
        assertEquals(EnforcementState.VERIFYING, verified.getPreviousState());
    }

    @Test
    public void testFailedVerificationBridge() {
        VerificationCoordinatorImpl coordinator = new VerificationCoordinatorImpl();
        VerificationResult failureRes = VerificationResult.hardFailure(VerificationConfidence.UNREACHABLE, "DeviceVerifier", "Device offline", 5);
        coordinator.setVerificationEngine(new MockCompositeEngine(failureRes));

        EnforcementTransactionRecord initial = EnforcementTransactionRecord.initial(
                "TX-VER-2", "TX-VER-2", "00:11:22:33:44:55", "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW
        ).transitionTo(EnforcementState.INSTALLED, "Installed ok");

        EnforcementTransactionRecord failed = coordinator.verify(initial, EnforcementTimeoutConfig.defaults());
        assertNotNull(failed);
        assertEquals(EnforcementState.FAILED, failed.getCurrentState());
        assertEquals(EnforcementState.VERIFYING, failed.getPreviousState());
    }
}

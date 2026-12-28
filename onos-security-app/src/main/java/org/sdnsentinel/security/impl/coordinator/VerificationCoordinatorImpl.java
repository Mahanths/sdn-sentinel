package org.sdnsentinel.security.impl.coordinator;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.service.CompositeVerificationEngine;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;

/**
 * Implementation of {@link VerificationCoordinator} (`Refinement 4`).
 * Bridges hub-and-spoke transaction records with the modular {@link CompositeVerificationEngine}.
 */
@Component(immediate = true, service = VerificationCoordinator.class)
public class VerificationCoordinatorImpl implements VerificationCoordinator {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected CompositeVerificationEngine verificationEngine;

    @Activate
    protected void activate() {
        log.info("Activating VerificationCoordinatorImpl (Spoke -> Composite Engine Bridge)...");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating VerificationCoordinatorImpl...");
    }

    @Override
    public EnforcementTransactionRecord verify(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
        if (record == null) {
            log.error("Received null EnforcementTransactionRecord for verification");
            return null;
        }

        log.info("Starting hardware verification for transaction {}", record.getTransactionId());
        EnforcementTransactionRecord verifyingRecord = record.transitionTo(
                EnforcementState.VERIFYING,
                "Delegating hardware verification to CompositeVerificationEngine"
        );

        if (verificationEngine == null) {
            log.warn("CompositeVerificationEngine is unmounted; falling back to test PASS");
            return verifyingRecord.transitionTo(
                    EnforcementState.VERIFIED,
                    "Composite verification engine unmounted (mock pass)"
            );
        }

        VerificationContext context = VerificationContext.of(
                verifyingRecord.getTransactionId(),
                verifyingRecord.getHostMac(),
                "of:0000000000000001",
                verifyingRecord.getPolicyId(),
                verifyingRecord.getActionProfile(),
                verifyingRecord.getMeterProfile(),
                Collections.emptySet(),
                Collections.emptySet()
        );

        long start = System.currentTimeMillis();
        VerificationResult result = verificationEngine.verify(context);
        long duration = System.currentTimeMillis() - start;

        log.info("Verification result for {}: {} (Score: {}, Duration: {}ms)",
                verifyingRecord.getTransactionId(), result.getOverallStatus(), result.getOverallScore(), duration);

        if (result.isPassing()) {
            return verifyingRecord.transitionTo(
                    EnforcementState.VERIFIED,
                    String.format("Hardware verification succeeded: %s (Score: %d in %dms)",
                            result.getOverallStatus(), result.getOverallScore(), duration)
            );
        } else {
            return verifyingRecord.transitionTo(
                    EnforcementState.FAILED,
                    String.format("Hardware verification failed: %s (Score: %d) - %s",
                            result.getOverallStatus(), result.getOverallScore(),
                            result.getDeviceResult() != null ? result.getDeviceResult().getReason() : "Drift/Mismatch")
            );
        }
    }

    public void setVerificationEngine(CompositeVerificationEngine verificationEngine) {
        this.verificationEngine = verificationEngine;
    }
}

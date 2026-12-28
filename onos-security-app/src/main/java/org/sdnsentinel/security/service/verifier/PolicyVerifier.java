package org.sdnsentinel.security.service.verifier;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.Verifier;

/**
 * Verifies semantic correspondence between PolicyDecision, compiled ExecutionPlan, and endpoint profile (`Refinement 2`).
 * Ensures that if a blocking or quarantining policy was issued, the corresponding drop flows and rate meters
 * were actually compiled and planned (`Rule 9`).
 */
public class PolicyVerifier implements Verifier {

    public static final String NAME = "PolicyVerifier";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public VerificationEvidence verify(VerificationContext context) {
        long start = System.currentTimeMillis();
        if (context == null) {
            return VerificationEvidence.failure(NAME, VerificationConfidence.UNKNOWN, "Missing verification context", 0, "");
        }

        ActionProfile profile = context.getActionProfile();
        if (profile != null && profile != ActionProfile.ALLOW_NORMAL) {
            boolean isBlocking = profile == ActionProfile.HARD_BLOCK ||
                    profile == ActionProfile.SOFT_BLOCK ||
                    profile == ActionProfile.EMERGENCY_BLOCK ||
                    profile == ActionProfile.QUARANTINE ||
                    profile == ActionProfile.TOTAL_ISOLATION ||
                    profile == ActionProfile.OBSERVATION;

            if (isBlocking && context.getExpectedFlowIds().isEmpty()) {
                return VerificationEvidence.failure(NAME, VerificationConfidence.DRIFT,
                        String.format("Policy profile %s requires block/isolation flows, but compiled plan has 0 expected flows", profile),
                        System.currentTimeMillis() - start, "Semantic mismatch between policy decision and execution plan");
            }

            boolean isRateLimit = profile.name().startsWith("RATE_LIMIT");
            if (isRateLimit && context.getExpectedMeterIds().isEmpty()) {
                return VerificationEvidence.failure(NAME, VerificationConfidence.DRIFT,
                        String.format("Policy profile %s requires rate limiting meters, but compiled plan has 0 expected meters", profile),
                        System.currentTimeMillis() - start, "Semantic mismatch between rate limit decision and execution plan");
            }
        }

        return VerificationEvidence.match(NAME, System.currentTimeMillis() - start,
                String.format("Policy correspondence verified for profile %s and policy ID %s", profile, context.getPolicyId()));
    }
}

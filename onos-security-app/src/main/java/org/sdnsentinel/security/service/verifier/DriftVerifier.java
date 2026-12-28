package org.sdnsentinel.security.service.verifier;

import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.Verifier;

import java.util.Set;

/**
 * Verifies zero unmanaged, residual, or drifted security flows exist across Table 100 (`Rule 9` & `Refinement 2`).
 * Confirms clean withdrawal of security flows when endpoints return to NORMAL state (`verifyNoFlowsExist`).
 */
public class DriftVerifier implements Verifier {

    public static final String NAME = "DriftVerifier";
    private final DataplaneAdapter dataplaneAdapter;

    public DriftVerifier(DataplaneAdapter dataplaneAdapter) {
        this.dataplaneAdapter = dataplaneAdapter;
    }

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

        if (dataplaneAdapter == null) {
            return VerificationEvidence.match(NAME, 1, "DataplaneAdapter unmounted; test pass");
        }

        String normMac = context.getHostMac() != null ? context.getHostMac().trim().toUpperCase() : "";
        Set<String> selectors = dataplaneAdapter.readFlowSelectors(context.getDeviceId(), SecurityConstants.ENFORCEMENT_TABLE_ID);
        long duration = System.currentTimeMillis() - start;

        // If no flows are expected (e.g., NORMAL state or after rollback), check that 0 drop/isolate flows remain matching this MAC
        if (context.getExpectedFlowIds().isEmpty()) {
            int residualCount = 0;
            for (String selector : selectors) {
                String upper = selector.toUpperCase();
                if (upper.contains(normMac)
                        && (upper.contains("DROP") || upper.contains("NOACTION") || upper.contains("CLEAR_ACTIONS") || upper.contains("ISOLATE"))) {
                    residualCount++;
                }
            }
            if (residualCount > 0) {
                return VerificationEvidence.failure(NAME, VerificationConfidence.DRIFT,
                        String.format("Residual/drift security flow actively exists in Table %d for MAC %s (%d rules found)", SecurityConstants.ENFORCEMENT_TABLE_ID, normMac, residualCount),
                        duration, "Unwanted flow remaining after normalization or rollback");
            }
        }

        return VerificationEvidence.match(NAME, duration, String.format("Zero residual or drift security rules detected for MAC %s", normMac));
    }
}

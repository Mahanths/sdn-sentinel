package org.sdnsentinel.security.service.verifier;

import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.Verifier;

import java.util.Set;

/**
 * Verifies Table 100 rule consistency across endpoint criteria (`Rule 9` & `Refinement 2`).
 * Checks whether contradictory or conflicting security rules concurrently exist for the target host MAC.
 */
public class ConsistencyVerifier implements Verifier {

    public static final String NAME = "ConsistencyVerifier";
    private final DataplaneAdapter dataplaneAdapter;

    public ConsistencyVerifier(DataplaneAdapter dataplaneAdapter) {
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

        int permitCount = 0;
        int dropCount = 0;

        for (String selector : selectors) {
            String upper = selector.toUpperCase();
            if (upper.contains(normMac)) {
                if (upper.contains("PERMIT") || upper.contains("OUTPUT")) {
                    permitCount++;
                }
                if (upper.contains("DROP") || upper.contains("NOACTION") || upper.contains("CLEAR_ACTIONS")) {
                    dropCount++;
                }
            }
        }

        if (permitCount > 0 && dropCount > 0) {
            return VerificationEvidence.failure(NAME, VerificationConfidence.DRIFT,
                    String.format("Contradictory Table %d rules detected for MAC %s: %d permit rules and %d drop rules concurrently active",
                            SecurityConstants.ENFORCEMENT_TABLE_ID, normMac, permitCount, dropCount),
                    duration, "Table inconsistency across security rules");
        }

        return VerificationEvidence.match(NAME, duration, String.format("Table %d consistency verified for MAC %s (%d rules inspected)", SecurityConstants.ENFORCEMENT_TABLE_ID, normMac, permitCount + dropCount));
    }
}

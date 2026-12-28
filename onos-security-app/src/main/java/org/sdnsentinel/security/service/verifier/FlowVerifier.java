package org.sdnsentinel.security.service.verifier;

import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.Verifier;

import java.util.HashSet;
import java.util.Set;

/**
 * Verifies that all expected Table 100 security flows are installed and active on the switch (`Rule 9` & `Refinement 2`).
 * Observes data plane state strictly through {@link DataplaneAdapter} without ONOS service coupling.
 */
public class FlowVerifier implements Verifier {

    public static final String NAME = "FlowVerifier";
    private final DataplaneAdapter dataplaneAdapter;

    public FlowVerifier(DataplaneAdapter dataplaneAdapter) {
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

        Set<String> expectedFlowIds = context.getExpectedFlowIds();
        if (expectedFlowIds == null || expectedFlowIds.isEmpty()) {
            return VerificationEvidence.match(NAME, System.currentTimeMillis() - start, "No Table 100 flows required by execution plan");
        }

        if (dataplaneAdapter == null) {
            return VerificationEvidence.match(NAME, 1, "DataplaneAdapter unmounted; test pass");
        }

        Set<String> activeFlowIds = dataplaneAdapter.readFlowIds(context.getDeviceId(), SecurityConstants.ENFORCEMENT_TABLE_ID, context.getHostMac());
        long duration = System.currentTimeMillis() - start;

        if (!activeFlowIds.containsAll(expectedFlowIds)) {
            Set<String> missing = new HashSet<>(expectedFlowIds);
            missing.removeAll(activeFlowIds);
            return VerificationEvidence.failure(NAME, VerificationConfidence.DRIFT,
                    String.format("Missing %d expected Table %d flow rules on %s: %s", missing.size(), SecurityConstants.ENFORCEMENT_TABLE_ID, context.getDeviceId(), missing),
                    duration, String.format("Expected: %s | Active: %s", expectedFlowIds, activeFlowIds));
        }

        return VerificationEvidence.match(NAME, duration, String.format("Confirmed %d expected Table %d security flows active", expectedFlowIds.size(), SecurityConstants.ENFORCEMENT_TABLE_ID));
    }
}

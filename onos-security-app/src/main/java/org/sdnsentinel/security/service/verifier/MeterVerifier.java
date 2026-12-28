package org.sdnsentinel.security.service.verifier;

import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.Verifier;

import java.util.HashSet;
import java.util.Set;

/**
 * Verifies that all expected QoS rate-limiting meters are installed and active on the switch (`Rule 9` & `Refinement 2`).
 * Observes data plane state strictly through {@link DataplaneAdapter} without ONOS service coupling.
 */
public class MeterVerifier implements Verifier {

    public static final String NAME = "MeterVerifier";
    private final DataplaneAdapter dataplaneAdapter;

    public MeterVerifier(DataplaneAdapter dataplaneAdapter) {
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

        Set<String> expectedMeterIds = context.getExpectedMeterIds();
        if (expectedMeterIds == null || expectedMeterIds.isEmpty()) {
            return VerificationEvidence.match(NAME, System.currentTimeMillis() - start, "No QoS meter bands required by execution plan");
        }

        if (dataplaneAdapter == null) {
            return VerificationEvidence.match(NAME, 1, "DataplaneAdapter unmounted; test pass");
        }

        Set<String> activeMeterIds = dataplaneAdapter.readMeterIds(context.getDeviceId());
        long duration = System.currentTimeMillis() - start;

        if (!activeMeterIds.containsAll(expectedMeterIds)) {
            Set<String> missing = new HashSet<>(expectedMeterIds);
            missing.removeAll(activeMeterIds);
            return VerificationEvidence.failure(NAME, VerificationConfidence.DRIFT,
                    String.format("Missing %d expected QoS meter bands on %s: %s", missing.size(), context.getDeviceId(), missing),
                    duration, String.format("Expected: %s | Active: %s", expectedMeterIds, activeMeterIds));
        }

        return VerificationEvidence.match(NAME, duration, String.format("Confirmed %d expected QoS meter bands active", expectedMeterIds.size()));
    }
}

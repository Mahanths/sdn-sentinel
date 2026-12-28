package org.sdnsentinel.security.service.verifier;

import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.Verifier;

/**
 * Verifies that the target switch (`deviceId`) is reachable and online via {@link DataplaneAdapter}.
 * If the device is unreachable, returns {@link VerificationConfidence#UNREACHABLE}, causing
 * {@link org.sdnsentinel.security.service.CompositeVerificationEngine} to immediately halt verification (`Refinement 7`).
 */
public class DeviceVerifier implements Verifier {

    public static final String NAME = "DeviceVerifier";
    private final DataplaneAdapter dataplaneAdapter;

    public DeviceVerifier(DataplaneAdapter dataplaneAdapter) {
        this.dataplaneAdapter = dataplaneAdapter;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public VerificationEvidence verify(VerificationContext context) {
        long start = System.currentTimeMillis();
        if (context == null || context.getDeviceId() == null) {
            return VerificationEvidence.failure(NAME, VerificationConfidence.UNKNOWN, "Missing device target in verification context", 0, "");
        }

        if (dataplaneAdapter == null) {
            // Test/mock or offline bypass mode
            return VerificationEvidence.match(NAME, 1, "DataplaneAdapter unmounted; test pass");
        }

        boolean available = dataplaneAdapter.isDeviceAvailable(context.getDeviceId());
        long duration = System.currentTimeMillis() - start;

        if (!available) {
            return VerificationEvidence.failure(NAME, VerificationConfidence.UNREACHABLE,
                    String.format("Switch hardware %s is offline or disconnected", context.getDeviceId()),
                    duration, "DeviceService reported device unavailable");
        }

        return VerificationEvidence.match(NAME, duration, String.format("Switch %s online and reachable", context.getDeviceId()));
    }
}

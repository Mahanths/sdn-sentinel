package org.sdnsentinel.security.service.verifier;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link MeterVerifier} matching and missing meter detection.
 */
public class MeterVerifierTest {

    private static class MockDataplaneAdapter implements DataplaneAdapter {
        private final Set<String> meters = new HashSet<>(Arrays.asList("meter-1", "meter-2"));

        @Override
        public boolean isDeviceAvailable(String deviceId) { return true; }

        @Override
        public Set<String> readFlowIds(String deviceId, int tableId, String macFilter) { return Collections.emptySet(); }

        @Override
        public Set<String> readFlowSelectors(String deviceId, int tableId) { return Collections.emptySet(); }

        @Override
        public Set<String> readMeterIds(String deviceId) { return new HashSet<>(meters); }
    }

    @Test
    public void testMeterMatch() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter();
        MeterVerifier verifier = new MeterVerifier(adapter);
        Set<String> expected = new HashSet<>(Arrays.asList("meter-1", "meter-2"));
        VerificationContext ctx = VerificationContext.of("V-1", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW, Collections.emptySet(), expected);

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(MeterVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.MATCH, ev.getStatus());
        assertTrue(ev.isPassing());
    }

    @Test
    public void testMeterMissingDrift() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter();
        MeterVerifier verifier = new MeterVerifier(adapter);
        Set<String> expected = new HashSet<>(Arrays.asList("meter-1", "meter-999"));
        VerificationContext ctx = VerificationContext.of("V-2", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW, Collections.emptySet(), expected);

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(MeterVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.DRIFT, ev.getStatus());
        assertEquals(10, ev.getScore());
        assertFalse(ev.isPassing());
    }
}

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
 * Unit tests verifying {@link DriftVerifier} residual flow checking and clean rollback confirmation.
 */
public class DriftVerifierTest {

    private static class MockDataplaneAdapter implements DataplaneAdapter {
        private final Set<String> selectors;
        MockDataplaneAdapter(Set<String> selectors) { this.selectors = selectors; }

        @Override
        public boolean isDeviceAvailable(String deviceId) { return true; }

        @Override
        public Set<String> readFlowIds(String deviceId, int tableId, String macFilter) { return Collections.emptySet(); }

        @Override
        public Set<String> readFlowSelectors(String deviceId, int tableId) { return new HashSet<>(selectors); }

        @Override
        public Set<String> readMeterIds(String deviceId) { return Collections.emptySet(); }
    }

    @Test
    public void testCleanTableNoDrift() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter(Collections.emptySet());
        DriftVerifier verifier = new DriftVerifier(adapter);
        VerificationContext ctx = VerificationContext.of("V-1", "00:11:22:33:44:55", "of:0000000000000001",
                "NONE", ActionProfile.ALLOW_NORMAL, MeterProfile.LOW, Collections.emptySet(), Collections.emptySet());

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(DriftVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.MATCH, ev.getStatus());
        assertTrue(ev.isPassing());
    }

    @Test
    public void testResidualFlowDriftDetected() {
        Set<String> selectors = new HashSet<>(Collections.singletonList("CRITERIA:[ETH_SRC:00:11:22:33:44:55, ACTION:DROP]"));
        MockDataplaneAdapter adapter = new MockDataplaneAdapter(selectors);
        DriftVerifier verifier = new DriftVerifier(adapter);
        VerificationContext ctx = VerificationContext.of("V-2", "00:11:22:33:44:55", "of:0000000000000001",
                "NONE", ActionProfile.ALLOW_NORMAL, MeterProfile.LOW, Collections.emptySet(), Collections.emptySet());

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(DriftVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.DRIFT, ev.getStatus());
        assertEquals(10, ev.getScore());
        assertFalse(ev.isPassing());
    }
}

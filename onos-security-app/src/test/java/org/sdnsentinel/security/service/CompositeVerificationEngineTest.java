package org.sdnsentinel.security.service;

import org.junit.Test;
import org.sdnsentinel.security.impl.CompositeVerificationEngineImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link CompositeVerificationEngine} sequential orchestration and short-circuit triggers.
 */
public class CompositeVerificationEngineTest {

    private static class MockDataplaneAdapter implements DataplaneAdapter {
        private boolean online = true;
        private final Set<String> flows = new HashSet<>(Arrays.asList("flow-101", "flow-102"));
        private final Set<String> meters = new HashSet<>(Collections.singletonList("meter-1"));

        @Override
        public boolean isDeviceAvailable(String deviceId) { return online; }

        @Override
        public Set<String> readFlowIds(String deviceId, int tableId, String macFilter) { return new HashSet<>(flows); }

        @Override
        public Set<String> readFlowSelectors(String deviceId, int tableId) { return Collections.emptySet(); }

        @Override
        public Set<String> readMeterIds(String deviceId) { return new HashSet<>(meters); }

        public void setOnline(boolean online) { this.online = online; }
    }

    @Test
    public void testFullPipelineSuccess() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter();
        CompositeVerificationEngineImpl engine = new CompositeVerificationEngineImpl();
        engine.setDataplaneAdapter(adapter);

        Set<String> expectedFlows = new HashSet<>(Arrays.asList("flow-101", "flow-102"));
        Set<String> expectedMeters = new HashSet<>(Collections.singletonList("meter-1"));
        VerificationContext ctx = VerificationContext.of("V-100", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW, expectedFlows, expectedMeters);

        VerificationResult res = engine.verify(ctx);
        assertEquals(VerificationConfidence.MATCH, res.getOverallStatus());
        assertEquals(100, res.getOverallScore());
        assertTrue(res.isPassing());
        assertNotNull(res.getDeviceResult());
        assertNotNull(res.getFlowResult());
        assertNotNull(res.getMeterResult());
        assertNotNull(res.getPolicyResult());
        assertNotNull(res.getConsistencyResult());
        assertNotNull(res.getDriftResult());
    }

    @Test
    public void testShortCircuitOnDeviceUnreachable() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter();
        adapter.setOnline(false);
        CompositeVerificationEngineImpl engine = new CompositeVerificationEngineImpl();
        engine.setDataplaneAdapter(adapter);

        VerificationContext ctx = VerificationContext.of("V-101", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW, Collections.emptySet(), Collections.emptySet());

        VerificationResult res = engine.verify(ctx);
        assertEquals(VerificationConfidence.UNREACHABLE, res.getOverallStatus());
        assertEquals(20, res.getOverallScore());
        assertFalse(res.isPassing());
        assertNotNull(res.getDeviceResult());
        assertEquals(VerificationConfidence.UNREACHABLE, res.getDeviceResult().getStatus());
        // Verify short-circuit: subsequent results return UNKNOWN ("Not checked") rather than running verifiers
        assertNotNull(res.getFlowResult());
        assertEquals(VerificationConfidence.UNKNOWN, res.getFlowResult().getStatus());
        assertEquals("Not checked", res.getFlowResult().getReason());
        assertNotNull(res.getMeterResult());
        assertEquals(VerificationConfidence.UNKNOWN, res.getMeterResult().getStatus());
    }
}

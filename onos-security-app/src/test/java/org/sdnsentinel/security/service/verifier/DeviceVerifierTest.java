package org.sdnsentinel.security.service.verifier;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;

import java.util.Collections;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link DeviceVerifier} reachability detection and short-circuit triggers.
 */
public class DeviceVerifierTest {

    private static class MockDataplaneAdapter implements DataplaneAdapter {
        private boolean online = true;

        @Override
        public boolean isDeviceAvailable(String deviceId) { return online; }

        @Override
        public Set<String> readFlowIds(String deviceId, int tableId, String macFilter) { return Collections.emptySet(); }

        @Override
        public Set<String> readFlowSelectors(String deviceId, int tableId) { return Collections.emptySet(); }

        @Override
        public Set<String> readMeterIds(String deviceId) { return Collections.emptySet(); }

        public void setOnline(boolean online) { this.online = online; }
    }

    @Test
    public void testDeviceOnlineMatch() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter();
        DeviceVerifier verifier = new DeviceVerifier(adapter);
        VerificationContext ctx = VerificationContext.of("V-1", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW, Collections.emptySet(), Collections.emptySet());

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(DeviceVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.MATCH, ev.getStatus());
        assertTrue(ev.isPassing());
        assertFalse(ev.isHardFailure());
    }

    @Test
    public void testDeviceOfflineUnreachable() {
        MockDataplaneAdapter adapter = new MockDataplaneAdapter();
        adapter.setOnline(false);
        DeviceVerifier verifier = new DeviceVerifier(adapter);
        VerificationContext ctx = VerificationContext.of("V-2", "00:11:22:33:44:55", "of:0000000000000001",
                "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW, Collections.emptySet(), Collections.emptySet());

        VerificationEvidence ev = verifier.verify(ctx);
        assertEquals(DeviceVerifier.NAME, ev.getVerifierName());
        assertEquals(VerificationConfidence.UNREACHABLE, ev.getStatus());
        assertEquals(20, ev.getScore());
        assertFalse(ev.isPassing());
        assertTrue(ev.isHardFailure());
    }
}

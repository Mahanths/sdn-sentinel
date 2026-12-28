package org.sdnsentinel.security.service;

import org.junit.Test;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link DataplaneAdapter} contract fulfillment via dummy test implementation.
 */
public class DataplaneAdapterTest {

    private static class DummyDataplaneAdapter implements DataplaneAdapter {
        private boolean online = true;
        private final Set<String> flows = new HashSet<>(Arrays.asList("flow-101", "flow-102"));
        private final Set<String> selectors = new HashSet<>(Arrays.asList("ETH_DST:00:11:22:33:44:55", "ETH_SRC:00:11:22:33:44:55"));
        private final Set<String> meters = new HashSet<>(Arrays.asList("meter-1", "meter-2"));

        @Override
        public boolean isDeviceAvailable(String deviceId) {
            return online && deviceId != null && !deviceId.isEmpty();
        }

        @Override
        public Set<String> readFlowIds(String deviceId, int tableId, String macFilter) {
            if (!isDeviceAvailable(deviceId) || tableId != 100) return new HashSet<>();
            return new HashSet<>(flows);
        }

        @Override
        public Set<String> readFlowSelectors(String deviceId, int tableId) {
            if (!isDeviceAvailable(deviceId) || tableId != 100) return new HashSet<>();
            return new HashSet<>(selectors);
        }

        @Override
        public Set<String> readMeterIds(String deviceId) {
            if (!isDeviceAvailable(deviceId)) return new HashSet<>();
            return new HashSet<>(meters);
        }

        public void setOnline(boolean online) { this.online = online; }
    }

    @Test
    public void testOnlineQueries() {
        DummyDataplaneAdapter adapter = new DummyDataplaneAdapter();
        assertTrue(adapter.isDeviceAvailable("of:0000000000000001"));
        assertEquals(2, adapter.readFlowIds("of:0000000000000001", 100, null).size());
        assertEquals(2, adapter.readFlowSelectors("of:0000000000000001", 100).size());
        assertEquals(2, adapter.readMeterIds("of:0000000000000001").size());
    }

    @Test
    public void testOfflineQueries() {
        DummyDataplaneAdapter adapter = new DummyDataplaneAdapter();
        adapter.setOnline(false);
        assertFalse(adapter.isDeviceAvailable("of:0000000000000001"));
        assertTrue(adapter.readFlowIds("of:0000000000000001", 100, null).isEmpty());
        assertTrue(adapter.readMeterIds("of:0000000000000001").isEmpty());
    }
}

package org.sdnsentinel.security.impl.coordinator;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

/**
 * Unit tests verifying {@link EnforcementTimeoutConfig} default bounds and equality.
 */
public class EnforcementTimeoutConfigTest {

    @Test
    public void testDefaultConfigValues() {
        EnforcementTimeoutConfig defaults = EnforcementTimeoutConfig.defaults();
        assertEquals(30_000L, defaults.getQueueTimeoutMs());
        assertEquals(5_000L, defaults.getCompileTimeoutMs());
        assertEquals(30_000L, defaults.getInstallTimeoutMs());
        assertEquals(20_000L, defaults.getVerifyTimeoutMs());
        assertEquals(30_000L, defaults.getRollbackTimeoutMs());
        assertEquals(15_000L, defaults.getRecoveryTimeoutMs());
        assertEquals(30_000L, defaults.getLockLeaseTimeoutMs());
    }

    @Test
    public void testCustomConfigAndNegativeFallback() {
        EnforcementTimeoutConfig custom = new EnforcementTimeoutConfig(-1L, 10_000L, 0L, 50_000L, 10L, -5L, 60_000L);
        assertEquals(30_000L, custom.getQueueTimeoutMs()); // fallback from -1
        assertEquals(10_000L, custom.getCompileTimeoutMs());
        assertEquals(30_000L, custom.getInstallTimeoutMs()); // fallback from 0
        assertEquals(50_000L, custom.getVerifyTimeoutMs());
        assertEquals(10L, custom.getRollbackTimeoutMs());
        assertEquals(15_000L, custom.getRecoveryTimeoutMs()); // fallback from -5
        assertEquals(60_000L, custom.getLockLeaseTimeoutMs());
    }

    @Test
    public void testEqualityAndHashCode() {
        EnforcementTimeoutConfig c1 = EnforcementTimeoutConfig.defaults();
        EnforcementTimeoutConfig c2 = EnforcementTimeoutConfig.defaults();
        assertEquals(c1, c2);
        assertEquals(c1.hashCode(), c2.hashCode());

        EnforcementTimeoutConfig c3 = new EnforcementTimeoutConfig(1L, 2L, 3L, 4L, 5L, 6L, 7L);
        assertNotEquals(c1, c3);
    }
}

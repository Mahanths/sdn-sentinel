package org.sdnsentinel.security.model;

import org.junit.Test;
import static org.junit.Assert.assertEquals;

public class TestDJavaBoundaries {

    @Test
    public void testJavaBoundaries() {
        PolicyCatalog catalog = new PolicyCatalog();
        
        Policy p1 = catalog.getPolicyForTrustScore(85.0f, false);
        assertEquals(PolicyCatalog.POLICY_DEFAULT_MONITORED, p1);
        
        Policy p2 = catalog.getPolicyForTrustScore(75.0f, false);
        assertEquals(PolicyCatalog.POLICY_RATE_LIMIT_5MBPS, p2);
        
        Policy p2a = catalog.getPolicyForTrustScore(65.0f, false);
        assertEquals(PolicyCatalog.POLICY_RATE_LIMIT_1MBPS, p2a);

        Policy p2b = catalog.getPolicyForTrustScore(55.0f, false);
        assertEquals(PolicyCatalog.POLICY_RATE_LIMIT_512KBPS, p2b);

        Policy p3 = catalog.getPolicyForTrustScore(35.0f, false);
        assertEquals(PolicyCatalog.POLICY_QUARANTINE, p3);
        
        Policy p4 = catalog.getPolicyForTrustScore(15.0f, false);
        assertEquals(PolicyCatalog.POLICY_BLOCKED, p4);
    }
}

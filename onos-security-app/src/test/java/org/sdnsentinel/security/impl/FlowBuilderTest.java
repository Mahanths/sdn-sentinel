package org.sdnsentinel.security.impl;

import org.junit.Test;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying exact match specification generation by FlowBuilder.
 */
public class FlowBuilderTest {

    private HostSecurityRecord createHost(String mac, String switchId) {
        HostLocationContext context = HostLocationContext.of(HostKey.of(mac, "NONE"), "10.0.0.50", switchId, "1");
        return new HostSecurityRecord(context);
    }

    @Test
    public void testBuildEmergencyBlockSpecification() {
        HostSecurityRecord host = createHost("00:11:22:33:44:55", "of:0000000000000001");
        Map<String, String> spec = FlowBuilder.buildFlowSpecification(host, ActionProfile.EMERGENCY_BLOCK, null);

        assertNotNull(spec);
        assertEquals("00:11:22:33:44:55", spec.get("mac"));
        assertEquals("of:0000000000000001", spec.get("deviceId"));
        assertEquals("100", spec.get("tableId"));
        assertEquals(String.valueOf(SecurityConstants.PRIORITY_EMERGENCY_BLOCK), spec.get("priority"));
        assertEquals("MAC", spec.get("selectorType"));
        assertEquals("DROP_ALL", spec.get("treatmentType"));
        assertEquals("true", spec.get("immediate"));
    }

    @Test
    public void testBuildQuarantineSpecification() {
        HostSecurityRecord host = createHost("AA:BB:CC:DD:EE:FF", "of:0000000000000002");
        Map<String, String> spec = FlowBuilder.buildFlowSpecification(host, ActionProfile.QUARANTINE, null);

        assertNotNull(spec);
        assertEquals("AA:BB:CC:DD:EE:FF", spec.get("mac"));
        assertEquals("100", spec.get("tableId"));
        assertEquals(String.valueOf(SecurityConstants.PRIORITY_ISOLATE), spec.get("priority"));
        assertEquals("MAC_EAST_WEST", spec.get("selectorType"));
        assertEquals("DROP_LAN_PERMIT_DHCP_DNS_CTRL", spec.get("treatmentType"));
    }

    @Test
    public void testBuildRateLimitSpecification() {
        HostSecurityRecord host = createHost("00:AA:00:BB:00:CC", "of:0000000000000001");
        Map<String, String> spec = FlowBuilder.buildFlowSpecification(host, ActionProfile.RATE_LIMIT_MEDIUM, java.util.Arrays.asList("MTR-101", "MTR-102"));

        assertNotNull(spec);
        assertEquals("00:AA:00:BB:00:CC", spec.get("mac"));
        assertEquals(String.valueOf(SecurityConstants.PRIORITY_RATE_LIMIT), spec.get("priority"));
        assertEquals("MAC_BIDIRECTIONAL", spec.get("selectorType"));
        assertEquals("METER_BIDIRECTIONAL", spec.get("treatmentType"));
        assertEquals("MTR-101", spec.get("meterIdSrc"));
        assertEquals("MTR-102", spec.get("meterIdDst"));
    }

    @Test
    public void testBuildMeterSpecification() {
        HostSecurityRecord host = createHost("00:11:22:33:44:55", "of:0000000000000001");
        Map<String, String> spec = FlowBuilder.buildMeterSpecification(host, MeterProfile.HIGH);

        assertNotNull(spec);
        assertEquals("00:11:22:33:44:55", spec.get("mac"));
        assertEquals("HIGH", spec.get("meterProfile"));
        assertEquals(String.valueOf(SecurityConstants.RATE_HIGH_KBPS), spec.get("rateKbps"));
        assertEquals(String.valueOf(SecurityConstants.RATE_HIGH_KBPS / 2), spec.get("burstKbps"));
    }

    @Test
    public void testComputeAppCookieDeterminism() {
        long cookie1 = FlowBuilder.computeAppCookie("00:11:22:33:44:55");
        long cookie2 = FlowBuilder.computeAppCookie("00:11:22:33:44:55");
        long cookie3 = FlowBuilder.computeAppCookie("AA:BB:CC:DD:EE:FF");

        assertEquals(cookie1, cookie2);
        assertTrue(cookie1 != cookie3);
        assertTrue((cookie1 & SecurityConstants.SENTINEL_COOKIE_NAMESPACE) == SecurityConstants.SENTINEL_COOKIE_NAMESPACE);
    }
}

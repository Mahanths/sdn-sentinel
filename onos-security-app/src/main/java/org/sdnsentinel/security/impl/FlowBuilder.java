package org.sdnsentinel.security.impl;

import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure, stateless domain builder that generates exact flow specifications (selectors, treatments,
 * priorities, table IDs, and cookies) for data plane enforcement.
 * Contains ZERO ONOS dependencies or data plane service calls (`Rule 5 & ADR Lock`).
 */
public final class FlowBuilder {

    private FlowBuilder() {
        // Stateless utility class
    }

    /**
     * Builds the parameter specification map for a security enforcement flow rule.
     *
     * @param host target endpoint security record
     * @param profile target action profile (SOFT_BLOCK, HARD_BLOCK, EMERGENCY_BLOCK, QUARANTINE, OBSERVATION, RATE_LIMIT_*)
     * @param meterIds optional list of attached meter IDs [source, destination]
     * @return parameter specification map consumable by ExecutionPlanExecutor
     */
    public static Map<String, String> buildFlowSpecification(HostSecurityRecord host, ActionProfile profile, java.util.List<String> meterIds) {
        if (host == null || host.getMac() == null) {
            throw new IllegalArgumentException("Target host or MAC address cannot be null");
        }

        Map<String, String> spec = new HashMap<>();
        String mac = host.getMac();
        String deviceId = (host.getSwitchId() != null && !"Unknown".equals(host.getSwitchId())) ? host.getSwitchId() : "of:0000000000000001";

        spec.put("mac", mac);
        spec.put("deviceId", deviceId);
        spec.put("tableId", String.valueOf(SecurityConstants.ENFORCEMENT_TABLE_ID)); // Authoritative enforcement table (Table 0)
        spec.put("cookie", String.valueOf(computeAppCookie(mac)));
        spec.put("actionProfile", profile != null ? profile.name() : ActionProfile.ALLOW_NORMAL.name());
        spec.put("priority", String.valueOf(resolvePriority(profile)));

        if (profile != null) {
            switch (profile) {
                case EMERGENCY_BLOCK:
                    spec.put("selectorType", "MAC_BIDIRECTIONAL");
                    spec.put("treatmentType", "DROP_ALL");
                    spec.put("immediate", "true");
                    break;

                case HARD_BLOCK:
                    spec.put("selectorType", "MAC_BIDIRECTIONAL");
                    spec.put("treatmentType", "DROP_ALL");
                    break;

                case SOFT_BLOCK:
                    spec.put("selectorType", "MAC_BIDIRECTIONAL");
                    spec.put("treatmentType", "DROP_USER_PERMIT_DHCP_ARP");
                    break;

                case QUARANTINE:
                    spec.put("selectorType", "MAC_EAST_WEST");
                    spec.put("treatmentType", "DROP_LAN_PERMIT_DHCP_DNS_CTRL");
                    break;

                case TOTAL_ISOLATION:
                    spec.put("selectorType", "MAC_EAST_WEST");
                    spec.put("treatmentType", "DROP_LAN_PERMIT_DHCP_ONLY");
                    break;

                case OBSERVATION:
                    spec.put("selectorType", "MAC");
                    spec.put("treatmentType", "OBSERVE_NORMAL");
                    break;

                case RATE_LIMIT_LOW:
                case RATE_LIMIT_MEDIUM:
                case RATE_LIMIT_HIGH:
                    spec.put("selectorType", "MAC_BIDIRECTIONAL");
                    spec.put("treatmentType", "METER_BIDIRECTIONAL");
                    if (meterIds != null && meterIds.size() >= 2) {
                        spec.put("meterIdSrc", meterIds.get(0));
                        spec.put("meterIdDst", meterIds.get(1));
                    }
                    break;

                case ALLOW_NORMAL:
                default:
                    spec.put("selectorType", "NONE");
                    spec.put("treatmentType", "CLEAR");
                    break;
            }
        }

        return spec;
    }

    /**
     * Builds the parameter specification map for a security enforcement rate-limiting meter.
     *
     * @param host target endpoint security record
     * @param profile target rate specification profile
     * @return meter specification map
     */
    public static Map<String, String> buildMeterSpecification(HostSecurityRecord host, MeterProfile profile) {
        if (host == null || host.getMac() == null) {
            throw new IllegalArgumentException("Target host or MAC address cannot be null");
        }

        Map<String, String> spec = new HashMap<>();
        String mac = host.getMac();
        String deviceId = (host.getSwitchId() != null && !"Unknown".equals(host.getSwitchId())) ? host.getSwitchId() : "of:0000000000000001";

        spec.put("mac", mac);
        spec.put("deviceId", deviceId);
        if (profile != null) {
            spec.put("meterProfile", profile.name());
        }
        spec.put("rateKbps", String.valueOf(resolveRateKbps(profile)));
        spec.put("burstKbps", String.valueOf(resolveBurstKbps(profile)));

        return spec;
    }

    /**
     * Computes a deterministic application cookie for a host MAC address under the Sentinel namespace.
     *
     * @param mac endpoint MAC address string
     * @return 64-bit appCookie integer
     */
    public static long computeAppCookie(String mac) {
        if (mac == null) {
            return SecurityConstants.SENTINEL_COOKIE_NAMESPACE;
        }
        long hash = Objects.hashCode(mac.toUpperCase().trim()) & 0x0000FFFFFFFFFFFFL;
        return SecurityConstants.SENTINEL_COOKIE_NAMESPACE | hash;
    }

    private static int resolvePriority(ActionProfile profile) {
        if (profile == null) {
            return SecurityConstants.PRIORITY_MONITOR;
        }
        switch (profile) {
            case EMERGENCY_BLOCK:
                return SecurityConstants.PRIORITY_EMERGENCY_BLOCK;
            case HARD_BLOCK:
                return SecurityConstants.PRIORITY_HARD_BLOCK;
            case SOFT_BLOCK:
                return SecurityConstants.PRIORITY_SOFT_BLOCK;
            case QUARANTINE:
            case TOTAL_ISOLATION:
                return SecurityConstants.PRIORITY_ISOLATE;
            case RATE_LIMIT_LOW:
            case RATE_LIMIT_MEDIUM:
            case RATE_LIMIT_HIGH:
                return SecurityConstants.PRIORITY_RATE_LIMIT;
            case OBSERVATION:
            default:
                return SecurityConstants.PRIORITY_MONITOR;
        }
    }

    private static int resolveRateKbps(MeterProfile profile) {
        if (profile == null) {
            return SecurityConstants.RATE_MEDIUM_KBPS;
        }
        switch (profile) {
            case LOW:
                return SecurityConstants.RATE_LOW_KBPS;
            case HIGH:
                return SecurityConstants.RATE_HIGH_KBPS;
            case MEDIUM:
            default:
                return SecurityConstants.RATE_MEDIUM_KBPS;
        }
    }

    private static int resolveBurstKbps(MeterProfile profile) {
        return resolveRateKbps(profile) / 2;
    }
}

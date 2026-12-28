package org.sdnsentinel.security.util;

import org.onlab.packet.IpAddress;
import org.onlab.packet.VlanId;
import org.onosproject.net.Host;
import org.onosproject.net.HostLocation;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

/**
 * 100% stateless transformation utility that normalizes ONOS Host objects into immutable HostLocationContext models.
 * Has zero external dependencies on storage, configuration, or active network services.
 */
public final class HostNormalizer {

    private HostNormalizer() {
        // Stateless utility class; prevent instantiation
    }

    public static String normalizeVlan(VlanId vlanId) {
        return (vlanId == null || vlanId.equals(VlanId.NONE)) ? "NONE" : vlanId.toString();
    }

    public static boolean isUsableIp(String ipStr) {
        if (ipStr == null) {
            return false;
        }
        String clean = ipStr.trim();
        return !clean.isEmpty() && !"0.0.0.0".equals(clean) && !"Unknown".equalsIgnoreCase(clean);
    }

    /**
     * Deterministically selects a managed usable IP if available, otherwise falls back to the first sorted IP or "Unknown".
     */
    public static String selectDeterministicIp(Set<IpAddress> ips, Predicate<String> managedFilter) {
        if (ips == null || ips.isEmpty()) {
            return "Unknown";
        }
        List<String> sorted = new ArrayList<>(ips.size());
        for (IpAddress ip : ips) {
            if (ip != null) {
                sorted.add(ip.toString());
            }
        }
        Collections.sort(sorted);
        String firstUsable = null;
        for (String candidate : sorted) {
            if (isUsableIp(candidate)) {
                if (firstUsable == null) {
                    firstUsable = candidate;
                }
                if (managedFilter == null || managedFilter.test(candidate)) {
                    return candidate;
                }
            }
        }
        if (firstUsable != null) {
            return firstUsable;
        }
        return sorted.isEmpty() ? "Unknown" : sorted.get(0);
    }

    /**
     * Normalizes an ONOS Host entity into an immutable HostLocationContext.
     *
     * @param host ONOS Host instance
     * @return HostLocationContext or null if host or MAC is missing
     */
    public static HostLocationContext normalize(Host host) {
        return normalize(host, null);
    }

    public static HostLocationContext normalize(Host host, Predicate<String> managedFilter) {
        if (host == null || host.mac() == null) {
            return null;
        }

        String macStr = host.mac().toString();
        String vlanStr = normalizeVlan(host.vlan());
        HostKey key = HostKey.of(macStr, vlanStr);

        String ipStr = selectDeterministicIp(host.ipAddresses(), managedFilter);

        HostLocation location = host.location();
        String deviceIdStr = (location != null && location.deviceId() != null) ? location.deviceId().toString() : "Unknown";
        String portStr = (location != null && location.port() != null) ? location.port().toString() : "Unknown";

        return HostLocationContext.of(key, ipStr, deviceIdStr, portStr, vlanStr, System.currentTimeMillis());
    }

    /**
     * Normalizes raw endpoint discovery attributes into an immutable HostLocationContext.
     *
     * @param mac MAC address string
     * @param vlan VLAN string
     * @param ip IP address string
     * @param deviceId Device/Switch ID string
     * @param portNumber Port number string
     * @return HostLocationContext
     */
    public static HostLocationContext normalizeRaw(String mac, String vlan, String ip, String deviceId, String portNumber) {
        if (mac == null || mac.trim().isEmpty()) {
            return null;
        }
        String vlanStr = (vlan == null || vlan.trim().isEmpty()) ? "NONE" : vlan;
        HostKey key = HostKey.of(mac, vlanStr);
        return HostLocationContext.of(key, ip, deviceId, portNumber, vlanStr, System.currentTimeMillis());
    }
}

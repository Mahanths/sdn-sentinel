package org.sdnsentinel.security.util;

import org.onlab.packet.MacAddress;
import org.sdnsentinel.security.exception.SecurityException;

/**
 * Utility class providing safe validation, normalization, and conversion helper methods
 * for MAC address strings across REST endpoints, command payloads, and data plane entries.
 */
public final class MacUtil {

    private MacUtil() {
        // Prevent instantiation
    }

    /**
     * Normalizes any input MAC string (e.g. "ea-56-04-c1-31-3b" or "ea5604c1313b")
     * into standard uppercase colon-separated format ("EA:56:04:C1:31:3B").
     *
     * @param rawMac input MAC string
     * @return normalized uppercase colon-separated string
     * @throws SecurityException if the string is null or invalid format
     */
    public static String normalize(String rawMac) {
        if (rawMac == null || rawMac.trim().isEmpty()) {
            throw new SecurityException("MAC address cannot be null or empty");
        }
        String cleaned = rawMac.trim().replace("-", ":").toUpperCase();
        try {
            MacAddress mac = MacAddress.valueOf(cleaned);
            return mac.toString().toUpperCase();
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Invalid MAC address format: " + rawMac, e);
        }
    }

    /**
     * Converts a string MAC address safely into an ONOS MacAddress instance.
     *
     * @param macString input MAC string
     * @return ONOS MacAddress object
     */
    public static MacAddress toMacAddress(String macString) {
        return MacAddress.valueOf(normalize(macString));
    }

    /**
     * Checks if two MAC strings represent the same hardware address regardless of case or delimiters.
     *
     * @param mac1 first MAC string
     * @param mac2 second MAC string
     * @return true if equivalent
     */
    public static boolean equals(String mac1, String mac2) {
        if (mac1 == null || mac2 == null) return false;
        try {
            return normalize(mac1).equals(normalize(mac2));
        } catch (SecurityException e) {
            return false;
        }
    }
}

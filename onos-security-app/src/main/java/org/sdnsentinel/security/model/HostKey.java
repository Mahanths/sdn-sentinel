package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable domain identifier for endpoint records stored in the distributed SecurityStore.
 * Encapsulates the endpoint MAC address and optional VLAN ID to support multi-tenant / multi-VLAN networks.
 */
public final class HostKey implements Serializable, Comparable<HostKey> {
    private static final long serialVersionUID = 1L;

    private final String macAddress;
    private final String vlanId;
    private transient int cachedHashCode;

    public HostKey(String macAddress, String vlanId) {
        this.macAddress = macAddress != null ? macAddress.trim().toUpperCase() : "UNKNOWN";
        this.vlanId = vlanId != null && !vlanId.trim().isEmpty() ? vlanId.trim().toUpperCase() : "NONE";
        this.cachedHashCode = Objects.hash(this.macAddress, this.vlanId);
    }

    public static HostKey of(String macAddress, String vlanId) {
        return new HostKey(macAddress, vlanId);
    }

    public static HostKey of(String macAddress) {
        return new HostKey(macAddress, "NONE");
    }

    public String getMacAddress() {
        return macAddress;
    }

    public String getVlanId() {
        return vlanId;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HostKey hostKey = (HostKey) o;
        return Objects.equals(macAddress, hostKey.macAddress) &&
               Objects.equals(vlanId, hostKey.vlanId);
    }

    @Override
    public int hashCode() {
        if (cachedHashCode == 0) {
            cachedHashCode = Objects.hash(macAddress, vlanId);
        }
        return cachedHashCode;
    }

    @Override
    public int compareTo(HostKey other) {
        if (other == null) return 1;
        int cmp = this.macAddress.compareTo(other.macAddress);
        if (cmp != 0) return cmp;
        return this.vlanId.compareTo(other.vlanId);
    }

    @Override
    public String toString() {
        return "HostKey{" + macAddress + "/" + vlanId + "}";
    }
}

package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable domain transfer object encapsulating normalized endpoint discovery and location context.
 * Used across HostNormalizer, HostContextManager, SecurityStore, Policy Engine, and ML Feature Extractor
 * to eliminate ad-hoc multi-parameter method signatures.
 */
public final class HostLocationContext implements Serializable {
    private static final long serialVersionUID = 1L;

    private final HostKey hostKey;
    private final String ip;
    private final String deviceId;
    private final String portNumber;
    private final String vlan;
    private final long timestamp;

    public HostLocationContext(HostKey hostKey, String ip, String deviceId, String portNumber, String vlan, long timestamp) {
        this.hostKey = Objects.requireNonNull(hostKey, "hostKey must not be null");
        this.ip = ip != null ? ip : "Unknown";
        this.deviceId = deviceId != null ? deviceId : "Unknown";
        this.portNumber = portNumber != null ? portNumber : "Unknown";
        this.vlan = vlan != null ? vlan : "NONE";
        this.timestamp = timestamp > 0 ? timestamp : System.currentTimeMillis();
    }

    public static HostLocationContext of(HostKey hostKey, String ip, String deviceId, String portNumber, String vlan, long timestamp) {
        return new HostLocationContext(hostKey, ip, deviceId, portNumber, vlan, timestamp);
    }

    public static HostLocationContext of(HostKey hostKey, String ip, String deviceId, String portNumber) {
        return new HostLocationContext(hostKey, ip, deviceId, portNumber, hostKey.getVlanId(), System.currentTimeMillis());
    }

    public HostKey getHostKey() {
        return hostKey;
    }

    public String getIp() {
        return ip;
    }

    public String getDeviceId() {
        return deviceId;
    }

    public String getPortNumber() {
        return portNumber;
    }

    public String getVlan() {
        return vlan;
    }

    public long getTimestamp() {
        return timestamp;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HostLocationContext that = (HostLocationContext) o;
        return timestamp == that.timestamp &&
                Objects.equals(hostKey, that.hostKey) &&
                Objects.equals(ip, that.ip) &&
                Objects.equals(deviceId, that.deviceId) &&
                Objects.equals(portNumber, that.portNumber) &&
                Objects.equals(vlan, that.vlan);
    }

    @Override
    public int hashCode() {
        return Objects.hash(hostKey, ip, deviceId, portNumber, vlan, timestamp);
    }

    @Override
    public String toString() {
        return String.format("HostLocationContext{key=%s, ip='%s', device='%s', port='%s', vlan='%s', ts=%d}",
                hostKey, ip, deviceId, portNumber, vlan, timestamp);
    }
}

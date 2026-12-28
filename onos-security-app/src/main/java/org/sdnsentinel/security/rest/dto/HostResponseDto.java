package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for endpoint security records (`GET /onos/v1/security/hosts/*`).
 * Strictly contract-only: excludes persistence version counters, optimistic locking metadata,
 * internal store timestamps, and Atomix implementation details.
 */
public final class HostResponseDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String mac;
    private final String ip;
    private final String vlan;
    private final String switchId;
    private final String portNumber;
    private final String manufacturer;
    private final String deviceType;
    private final String role;
    private final float trustScore;
    private final float behaviourScore;
    private final float riskScore;
    private final String currentState;
    private final String assignedPolicyId;
    private final long firstSeen;
    private final long lastSeen;
    private final int connectionCount;

    /**
     * Default constructor for Jackson serialization/deserialization.
     */
    public HostResponseDto() {
        this.mac = "";
        this.ip = "";
        this.vlan = "None";
        this.switchId = "";
        this.portNumber = "";
        this.manufacturer = "";
        this.deviceType = "";
        this.role = "";
        this.trustScore = 100.0f;
        this.behaviourScore = 100.0f;
        this.riskScore = 0.0f;
        this.currentState = "UNKNOWN";
        this.assignedPolicyId = "";
        this.firstSeen = 0L;
        this.lastSeen = 0L;
        this.connectionCount = 0;
    }

    public HostResponseDto(String mac, String ip, String vlan, String switchId, String portNumber,
                           String manufacturer, String deviceType, String role,
                           float trustScore, float behaviourScore, float riskScore,
                           String currentState, String assignedPolicyId,
                           long firstSeen, long lastSeen, int connectionCount) {
        this.mac = mac != null ? mac : "";
        this.ip = ip != null ? ip : "";
        this.vlan = vlan != null ? vlan : "None";
        this.switchId = switchId != null ? switchId : "";
        this.portNumber = portNumber != null ? portNumber : "";
        this.manufacturer = manufacturer != null ? manufacturer : "";
        this.deviceType = deviceType != null ? deviceType : "";
        this.role = role != null ? role : "";
        this.trustScore = trustScore;
        this.behaviourScore = behaviourScore;
        this.riskScore = riskScore;
        this.currentState = currentState != null ? currentState : "UNKNOWN";
        this.assignedPolicyId = assignedPolicyId != null ? assignedPolicyId : "";
        this.firstSeen = firstSeen;
        this.lastSeen = lastSeen;
        this.connectionCount = connectionCount;
    }

    public String getMac() { return mac; }
    public String getIp() { return ip; }
    public String getVlan() { return vlan; }
    public String getSwitchId() { return switchId; }
    public String getPortNumber() { return portNumber; }
    public String getManufacturer() { return manufacturer; }
    public String getDeviceType() { return deviceType; }
    public String getRole() { return role; }
    public float getTrustScore() { return trustScore; }
    public float getBehaviourScore() { return behaviourScore; }
    public float getRiskScore() { return riskScore; }
    public String getCurrentState() { return currentState; }
    public String getAssignedPolicyId() { return assignedPolicyId; }
    public long getFirstSeen() { return firstSeen; }
    public long getLastSeen() { return lastSeen; }
    public int getConnectionCount() { return connectionCount; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HostResponseDto that = (HostResponseDto) o;
        return Float.compare(that.trustScore, trustScore) == 0 &&
               Float.compare(that.behaviourScore, behaviourScore) == 0 &&
               Float.compare(that.riskScore, riskScore) == 0 &&
               firstSeen == that.firstSeen &&
               lastSeen == that.lastSeen &&
               connectionCount == that.connectionCount &&
               Objects.equals(mac, that.mac) &&
               Objects.equals(ip, that.ip) &&
               Objects.equals(vlan, that.vlan) &&
               Objects.equals(switchId, that.switchId) &&
               Objects.equals(portNumber, that.portNumber) &&
               Objects.equals(currentState, that.currentState) &&
               Objects.equals(assignedPolicyId, that.assignedPolicyId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(mac, ip, vlan, switchId, portNumber, trustScore, behaviourScore, riskScore, currentState, assignedPolicyId);
    }
}

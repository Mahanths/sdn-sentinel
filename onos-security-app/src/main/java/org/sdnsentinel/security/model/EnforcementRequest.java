package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Data Transfer Object (DTO) capturing an inbound enforcement request submitted to the REST API.
 */
public class EnforcementRequest implements Serializable {
    private static final long serialVersionUID = 1L;

    private String mac;
    private String ip;
    private String action; // ALLOW, MONITOR, RATE_LIMIT, ISOLATE, BLOCK, RECOVER
    private String profile; // e.g., HARD_BLOCK, SOFT_BLOCK, QUARANTINE, LOW, MEDIUM, HIGH
    private float trustScore;
    private String reason;
    private String source; // e.g., ML, ADMIN, RECOVERY
    private boolean permanent;

    public EnforcementRequest() {
    }

    public EnforcementRequest(String mac, String ip, String action, String profile, float trustScore, String reason, String source, boolean permanent) {
        this.mac = mac;
        this.ip = ip;
        this.action = action;
        this.profile = profile;
        this.trustScore = trustScore;
        this.reason = reason;
        this.source = source;
        this.permanent = permanent;
    }

    public String getMac() { return mac; }
    public void setMac(String mac) { this.mac = mac; }

    public String getIp() { return ip; }
    public void setIp(String ip) { this.ip = ip; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getProfile() { return profile; }
    public void setProfile(String profile) { this.profile = profile; }

    public float getTrustScore() { return trustScore; }
    public void setTrustScore(float trustScore) { this.trustScore = trustScore; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }

    public boolean isPermanent() { return permanent; }
    public void setPermanent(boolean permanent) { this.permanent = permanent; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnforcementRequest that = (EnforcementRequest) o;
        return Float.compare(that.trustScore, trustScore) == 0 &&
               permanent == that.permanent &&
               Objects.equals(mac, that.mac) &&
               Objects.equals(ip, that.ip) &&
               Objects.equals(action, that.action) &&
               Objects.equals(profile, that.profile) &&
               Objects.equals(reason, that.reason) &&
               Objects.equals(source, that.source);
    }

    @Override
    public int hashCode() {
        return Objects.hash(mac, ip, action, profile, trustScore, reason, source, permanent);
    }
}

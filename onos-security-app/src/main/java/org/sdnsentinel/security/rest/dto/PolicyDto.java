package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for security policy definitions (`GET /onos/v1/security/policies`).
 * Decouples internal ONOS domain models from public REST contract representation.
 */
public final class PolicyDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String policyId;
    private final int version;
    private final String targetState;
    private final String actionProfile;
    private final String meterProfile;
    private final float trustMin;
    private final float trustMax;
    private final long createdAt;
    private final String description;

    public PolicyDto() {
        this.policyId = "";
        this.version = 1;
        this.targetState = "MONITORED";
        this.actionProfile = "ALLOW_NORMAL";
        this.meterProfile = null;
        this.trustMin = 0.0f;
        this.trustMax = 100.0f;
        this.createdAt = 0L;
        this.description = "";
    }

    public PolicyDto(String policyId, int version, String targetState, String actionProfile,
                     String meterProfile, float trustMin, float trustMax, long createdAt, String description) {
        this.policyId = policyId != null ? policyId : "";
        this.version = version;
        this.targetState = targetState != null ? targetState : "UNKNOWN";
        this.actionProfile = actionProfile != null ? actionProfile : "ALLOW_NORMAL";
        this.meterProfile = meterProfile;
        this.trustMin = trustMin;
        this.trustMax = trustMax;
        this.createdAt = createdAt;
        this.description = description != null ? description : "";
    }

    public String getPolicyId() { return policyId; }
    public int getVersion() { return version; }
    public String getTargetState() { return targetState; }
    public String getActionProfile() { return actionProfile; }
    public String getMeterProfile() { return meterProfile; }
    public float getTrustMin() { return trustMin; }
    public float getTrustMax() { return trustMax; }
    public long getCreatedAt() { return createdAt; }
    public String getDescription() { return description; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        PolicyDto policyDto = (PolicyDto) o;
        return version == policyDto.version &&
               Float.compare(policyDto.trustMin, trustMin) == 0 &&
               Float.compare(policyDto.trustMax, trustMax) == 0 &&
               createdAt == policyDto.createdAt &&
               Objects.equals(policyId, policyDto.policyId) &&
               Objects.equals(targetState, policyDto.targetState) &&
               Objects.equals(actionProfile, policyDto.actionProfile) &&
               Objects.equals(meterProfile, policyDto.meterProfile) &&
               Objects.equals(description, policyDto.description);
    }

    @Override
    public int hashCode() {
        return Objects.hash(policyId, version, targetState, actionProfile, meterProfile, trustMin, trustMax, createdAt, description);
    }
}

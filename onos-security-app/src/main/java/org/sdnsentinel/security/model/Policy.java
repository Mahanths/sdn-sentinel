package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable, versioned definition of a security policy assigned to an endpoint or group of endpoints.
 */
public class Policy implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String policyId;
    private final int version;
    private final SecurityState targetState;
    private final ActionProfile actionProfile;
    private final MeterProfile meterProfile;
    private final float trustMin;
    private final float trustMax;
    private final long createdAt;
    private final String description;

    public Policy(String policyId, int version, SecurityState targetState, ActionProfile actionProfile,
                  MeterProfile meterProfile, float trustMin, float trustMax, long createdAt, String description) {
        this.policyId = policyId;
        this.version = version;
        this.targetState = targetState;
        this.actionProfile = actionProfile;
        this.meterProfile = meterProfile;
        this.trustMin = trustMin;
        this.trustMax = trustMax;
        this.createdAt = createdAt;
        this.description = description;
    }

    public String getPolicyId() { return policyId; }
    public int getVersion() { return version; }
    public SecurityState getTargetState() { return targetState; }
    public ActionProfile getActionProfile() { return actionProfile; }
    public MeterProfile getMeterProfile() { return meterProfile; }
    public float getTrustMin() { return trustMin; }
    public float getTrustMax() { return trustMax; }
    public long getCreatedAt() { return createdAt; }
    public String getDescription() { return description; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Policy policy = (Policy) o;
        return version == policy.version &&
               Float.compare(policy.trustMin, trustMin) == 0 &&
               Float.compare(policy.trustMax, trustMax) == 0 &&
               createdAt == policy.createdAt &&
               Objects.equals(policyId, policy.policyId) &&
               targetState == policy.targetState &&
               actionProfile == policy.actionProfile &&
               meterProfile == policy.meterProfile &&
               Objects.equals(description, policy.description);
    }

    @Override
    public int hashCode() {
        return Objects.hash(policyId, version, targetState, actionProfile, meterProfile, trustMin, trustMax, createdAt, description);
    }

    @Override
    public String toString() {
        return "Policy{" +
               "id='" + policyId + '\'' +
               ", v=" + version +
               ", state=" + targetState +
               ", profile=" + actionProfile +
               ", meter=" + meterProfile +
               '}';
    }
}

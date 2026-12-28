package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable, deterministic evaluation result produced by the PolicyEngine.
 * Separates pure policy computation from persistent state mutation.
 */
public class PolicyDecision implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String macAddress;
    private final String vlanId;
    private final String policyId;
    private final SecurityState targetState;
    private final ActionProfile actionProfile;
    private final MeterProfile meterProfile;
    private final String reason;
    private final boolean overrideCurrent;
    private final long timestamp;
    private final Integer customRateKbps;
    // Transient target trust sync for manual Verify (80) and preset Throttle (75/65/55); preserves Kryo layout.
    private final transient Float targetTrustScore;

    public PolicyDecision(String macAddress, String vlanId, String policyId, SecurityState targetState,
                          ActionProfile actionProfile, MeterProfile meterProfile, String reason,
                          boolean overrideCurrent, long timestamp, Integer customRateKbps) {
        this(macAddress, vlanId, policyId, targetState, actionProfile, meterProfile, reason,
                overrideCurrent, timestamp, customRateKbps, null);
    }

    public PolicyDecision(String macAddress, String vlanId, String policyId, SecurityState targetState,
                          ActionProfile actionProfile, MeterProfile meterProfile, String reason,
                          boolean overrideCurrent, long timestamp, Integer customRateKbps,
                          Float targetTrustScore) {
        this.macAddress = macAddress != null ? macAddress.toUpperCase() : null;
        this.vlanId = vlanId != null ? vlanId.trim() : null;
        this.policyId = policyId;
        this.targetState = targetState;
        this.actionProfile = actionProfile;
        this.meterProfile = meterProfile;
        this.reason = reason;
        this.overrideCurrent = overrideCurrent;
        this.timestamp = timestamp;
        this.customRateKbps = customRateKbps;
        this.targetTrustScore = targetTrustScore;
    }

    public PolicyDecision(String macAddress, String vlanId, String policyId, SecurityState targetState,
                          ActionProfile actionProfile, MeterProfile meterProfile, String reason,
                          boolean overrideCurrent, long timestamp) {
        this(macAddress, vlanId, policyId, targetState, actionProfile, meterProfile, reason, overrideCurrent, timestamp, null, null);
    }

    public String getMacAddress() { return macAddress; }
    public String getVlanId() { return vlanId; }
    public String getPolicyId() { return policyId; }
    public SecurityState getTargetState() { return targetState; }
    public ActionProfile getActionProfile() { return actionProfile; }
    public MeterProfile getMeterProfile() { return meterProfile; }
    public String getReason() { return reason; }
    public boolean isOverrideCurrent() { return overrideCurrent; }
    public long getTimestamp() { return timestamp; }
    public Integer getCustomRateKbps() { return customRateKbps; }
    public Float getTargetTrustScore() { return targetTrustScore; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        PolicyDecision decision = (PolicyDecision) o;
        return overrideCurrent == decision.overrideCurrent &&
               timestamp == decision.timestamp &&
               Objects.equals(macAddress, decision.macAddress) &&
               Objects.equals(vlanId, decision.vlanId) &&
               Objects.equals(policyId, decision.policyId) &&
               targetState == decision.targetState &&
               actionProfile == decision.actionProfile &&
               meterProfile == decision.meterProfile &&
               Objects.equals(reason, decision.reason) &&
               Objects.equals(customRateKbps, decision.customRateKbps);
    }

    @Override
    public int hashCode() {
        return Objects.hash(macAddress, vlanId, policyId, targetState, actionProfile, meterProfile, reason, overrideCurrent, timestamp, customRateKbps);
    }

    @Override
    public String toString() {
        return "PolicyDecision{" +
               "mac='" + macAddress + '\'' +
               ", vlan='" + vlanId + '\'' +
               ", policyId='" + policyId + '\'' +
               ", state=" + targetState +
               ", profile=" + actionProfile +
               ", meter=" + meterProfile +
               ", customRateKbps=" + customRateKbps +
               ", override=" + overrideCurrent +
               ", reason='" + reason + '\'' +
               '}';
    }
}

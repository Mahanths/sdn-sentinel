package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;

import java.io.Serializable;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable verification context payload (`Refinement 3`).
 * Encapsulates all domain parameters (execution ID, policy criteria, switch target, and expected hardware IDs)
 * passed across verifiers, avoiding parameter scatter.
 */
public final class VerificationContext implements Serializable {

    private static final long serialVersionUID = 1L;

    private final String verificationId;
    private final String correlationId;
    private final String hostMac;
    private final String deviceId;
    private final String policyId;
    private final ActionProfile actionProfile;
    private final MeterProfile meterProfile;
    private final Set<String> expectedFlowIds;
    private final Set<String> expectedMeterIds;
    private final long timestamp;

    public VerificationContext(String verificationId,
                               String correlationId,
                               String hostMac,
                               String deviceId,
                               String policyId,
                               ActionProfile actionProfile,
                               MeterProfile meterProfile,
                               Set<String> expectedFlowIds,
                               Set<String> expectedMeterIds,
                               long timestamp) {
        this.verificationId = Objects.requireNonNull(verificationId, "verificationId cannot be null");
        this.correlationId = correlationId != null ? correlationId : verificationId;
        this.hostMac = Objects.requireNonNull(hostMac, "hostMac cannot be null");
        this.deviceId = (deviceId != null && !"Unknown".equals(deviceId)) ? deviceId : "of:0000000000000001";
        this.policyId = policyId != null ? policyId : "NONE";
        this.actionProfile = actionProfile != null ? actionProfile : ActionProfile.ALLOW_NORMAL;
        this.meterProfile = meterProfile;
        this.expectedFlowIds = expectedFlowIds != null ? Collections.unmodifiableSet(new HashSet<>(expectedFlowIds)) : Collections.emptySet();
        this.expectedMeterIds = expectedMeterIds != null ? Collections.unmodifiableSet(new HashSet<>(expectedMeterIds)) : Collections.emptySet();
        this.timestamp = timestamp > 0 ? timestamp : System.currentTimeMillis();
    }

    public static VerificationContext of(String verificationId,
                                         String hostMac,
                                         String deviceId,
                                         String policyId,
                                         ActionProfile actionProfile,
                                         MeterProfile meterProfile,
                                         Set<String> expectedFlowIds,
                                         Set<String> expectedMeterIds) {
        return new VerificationContext(verificationId, verificationId, hostMac, deviceId, policyId,
                actionProfile, meterProfile, expectedFlowIds, expectedMeterIds, System.currentTimeMillis());
    }

    public String getVerificationId() { return verificationId; }
    public String getCorrelationId() { return correlationId; }
    public String getHostMac() { return hostMac; }
    public String getDeviceId() { return deviceId; }
    public String getPolicyId() { return policyId; }
    public ActionProfile getActionProfile() { return actionProfile; }
    public MeterProfile getMeterProfile() { return meterProfile; }
    public Set<String> getExpectedFlowIds() { return expectedFlowIds; }
    public Set<String> getExpectedMeterIds() { return expectedMeterIds; }
    public long getTimestamp() { return timestamp; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        VerificationContext that = (VerificationContext) o;
        return timestamp == that.timestamp &&
                verificationId.equals(that.verificationId) &&
                hostMac.equals(that.hostMac) &&
                deviceId.equals(that.deviceId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(verificationId, hostMac, deviceId, timestamp);
    }

    @Override
    public String toString() {
        return String.format("VerificationContext{id='%s', mac='%s', dev='%s', pol='%s', flows=%d, meters=%d}",
                verificationId, hostMac, deviceId, policyId, expectedFlowIds.size(), expectedMeterIds.size());
    }
}

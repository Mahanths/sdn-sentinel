package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.telemetry.TimingRecorder.TelemetryCarrier;

import java.util.Set;

/**
 * Service interface owning deep data plane read-back verification and rollback verification.
 * Verifies exact flow attributes (cookie, priority, tableId, selector, treatment, state)
 * and confirms complete flow withdrawal during atomic rollback (`verifyNoFlowsExist`).
 */
public interface VerificationService {

    /**
     * Performs deep read-back verification of installed flow rules against active switch flow tables.
     * Verifies exact cookie, tableId (100), priority, selector, and treatment invariants.
     *
     * @param host target endpoint security record
     * @param expectedFlowIds set of flow identifier strings to verify
     * @param profile expected ActionProfile governing flow invariants
     * @return true if all flows actively exist and exactly match profile invariants, false if drift detected
     */
    boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile);

    default boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile, TelemetryCarrier telemetry) {
        return verifyFlows(host, expectedFlowIds, profile);
    }

    /**
     * Performs read-back verification of installed meters against active switch meter tables.
     *
     * @param host target endpoint security record
     * @param expectedMeterIds set of meter identifier strings to verify
     * @param profile expected MeterProfile rate parameters
     * @return true if meters exist and match desired bandwidth bands, false otherwise
     */
    boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile);

    default boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile, TelemetryCarrier telemetry) {
        return verifyMeters(host, expectedMeterIds, profile);
    }

    /**
     * Verifies atomic rollback completion by checking that zero security flow rules remain
     * in the switch data plane (Table 100) for the specified MAC address.
     *
     * @param mac endpoint MAC address string
     * @param deviceId switch DeviceId string
     * @return true if switch flow table confirms zero matching flows remain, false if residual rules exist
     */
    boolean verifyNoFlowsExist(String mac, String deviceId);

    default boolean verifyNoFlowsExist(String mac, String deviceId, TelemetryCarrier telemetry) {
        return verifyNoFlowsExist(mac, deviceId);
    }

    /**
     * Verifies atomic rollback completion by checking that zero specified meters remain active
     * (ADDED or PENDING_ADD) on the target switch.
     */
    default boolean verifyNoMetersExist(String mac, Set<String> expectedMeterIds, String deviceId) {
        return true;
    }

    /**
     * Verifies that the switch device is currently connected and reachable for OpenFlow programming.
     *
     * @param deviceId switch DeviceId string
     * @return true if device available, false otherwise
     */
    boolean isDeviceReachable(String deviceId);
}

package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.Set;

/**
 * Service interface owning all OpenFlow datapath meter allocation, modification,
 * and withdrawal for endpoint rate-limiting and bandwidth throttling.
 * <p>
 * @Stage4ExtensionHook Stage 4/5 extension injection point for dynamic QoS meter band management (`[STAGE-4/5-INSERTION-POINT]`).
 * @Stage5ExtensionHook Defines placeholder service contract for Stage 5 granular hardware bandwidth allocation and rate throttling.
 */
public interface MeterManagerService {

    /**
     * Allocates and submits data plane meters for an endpoint according to a MeterProfile.
     * Generates two independent meters: one for outbound (source) and one for inbound (destination) traffic.
     *
     * @param host target host record
     * @param profile target MeterProfile rate specification (LOW, MEDIUM, HIGH)
     * @param customRateKbps custom numeric rate (optional override)
     * @param transactionId unique transaction tracking ID
     * @return List containing the allocated MeterIds [sourceMeterId, destinationMeterId], or null/empty if failed
     */
    java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String transactionId);

    /**
     * Removes all active rate-limiting meters associated with the specified MAC address.
     *
     * @param mac MAC address string
     * @return count of removed meters
     */
    int removeAllMeters(String mac);

    /**
     * Withdraws a specific meter by its string identifier.
     *
     * @param meterId string representation of the MeterId
     * @param deviceId string representation of the switch DeviceId
     * @return true if successfully withdrawn, false otherwise
     */
    boolean removeMeterById(String meterId, String deviceId);

    /**
     * Verifies that the specified set of meter IDs actively exist and are ADDED on the switch.
     *
     * @param meterIds set of expected MeterId strings
     * @param deviceId switch DeviceId string
     * @return true if all meters exist on the device, false otherwise
     */
    boolean verifyMetersExist(Set<String> meterIds, String deviceId);

    /**
     * R09-05: True when pending meter removal timed out and the METER_TABLE_DIRTY circuit breaker is open.
     */
    default boolean isMeterTableDirty() {
        return false;
    }

    /**
     * R09-05: Diagnostic reason when the METER_TABLE_DIRTY breaker is open, or null if clean.
     */
    default String getMeterHealthReason() {
        return null;
    }

    /**
     * R09-05: Total count of meters currently tracked as unconfirmed pending removal.
     */
    default int getPendingRemovalMeterCount() {
        return 0;
    }

    /**
     * R10-L4: Total count of app-owned meters currently in PENDING_ADD state.
     */
    default int getPendingAddMeterCount() {
        return 0;
    }

    /**
     * R09-05: Reopens the METER_TABLE_DIRTY breaker strictly after verifying all pending removals are absent.
     */
    default boolean clearMeterTableDirtyIfClean(String deviceId) {
        return !isMeterTableDirty();
    }
}

package org.sdnsentinel.security.service;

import java.util.Set;

/**
 * Strictly read-only domain interface for observing SDN data plane switch hardware (`Refinement 5`).
 * Acts as the boundary decoupling upper-layer verifiers and coordinators from controller transport APIs (`Rule 15`).
 * No ONOS packages (`org.onosproject.*`) are permitted in or above this interface.
 */
public interface DataplaneAdapter {

    /**
     * Checks whether the target physical or virtual switch (`deviceId`) is online and reachable.
     *
     * @param deviceId Switch target URI/ID (e.g., "of:0000000000000001").
     * @return true if the device is active and reachable; false if disconnected or unreachable.
     */
    boolean isDeviceAvailable(String deviceId);

    /**
     * Reads active flow rule identifiers (`FlowId` string representations) currently installed on the
     * specified switch table matching the given application cookie or MAC filter.
     *
     * @param deviceId Target switch ID.
     * @param tableId Target table index (e.g., Table 100 for security enforcement).
     * @param macFilter Optional normalized MAC address criteria filter (or null for all table flows).
     * @return Set of active flow IDs matching the criteria.
     */
    Set<String> readFlowIds(String deviceId, int tableId, String macFilter);

    /**
     * Reads active flow criteria selectors string descriptions (`criteria().toString()`) currently installed
     * in the specified table. Used by {@link org.sdnsentinel.security.service.verifier.DriftVerifier}
     * and {@link org.sdnsentinel.security.service.verifier.ConsistencyVerifier} to detect conflicting or residual rules.
     *
     * @param deviceId Target switch ID.
     * @param tableId Target table index.
     * @return Set of criteria string descriptions in Table 100.
     */
    Set<String> readFlowSelectors(String deviceId, int tableId);

    /**
     * Reads active QoS meter identifiers allocated on the target switch.
     *
     * @param deviceId Target switch ID.
     * @return Set of allocated meter IDs.
     */
    Set<String> readMeterIds(String deviceId);
}

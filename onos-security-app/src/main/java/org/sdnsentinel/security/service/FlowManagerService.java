package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostSecurityRecord;

import java.util.Set;

/**
 * Service interface owning all OpenFlow datapath flow rule generation, installation,
 * modification, and withdrawal for endpoint security enforcement.
 * <p>
 * @Stage4ExtensionHook Stage 4/5 extension injection point for dynamic OpenFlow table pipeline management (`[STAGE-4/5-INSERTION-POINT]`).
 * @Stage5ExtensionHook Defines placeholder service contract for Stage 5 high-speed hardware datapath rule installation and tracking.
 */
public interface FlowManagerService {

    /**
     * Installs block flow rules corresponding to the specified ActionProfile against an endpoint.
     *
     * @param host target host record
     * @param profile target ActionProfile (SOFT_BLOCK, HARD_BLOCK, EMERGENCY_BLOCK)
     * @param transactionId unique transaction tracking ID
     * @return set of installed FlowRule identifier strings
     */
    Set<String> installBlockFlows(HostSecurityRecord host, ActionProfile profile, String transactionId);

    /**
     * Installs rate-limiting redirection or throttling flow rules referencing specific Meter IDs.
     *
     * @param host target host record
     * @param meterIds list of string representations of the attached MeterIds [source, destination]
     * @param transactionId unique transaction tracking ID
     * @return set of installed FlowRule identifier strings
     */
    Set<String> installRateLimitFlows(HostSecurityRecord host, java.util.List<String> meterIds, String transactionId);

    /**
     * Installs rate-limiting flow rules preserving the specific rate-limit ActionProfile band.
     */
    default Set<String> installRateLimitFlows(
            HostSecurityRecord host,
            ActionProfile profile,
            java.util.List<String> meterIds,
            String transactionId) {
        return installRateLimitFlows(host, meterIds, transactionId);
    }

    /**
     * Installs monitoring/mirroring or telemetry observation flow rules for an endpoint.
     *
     * @param host target host record
     * @param transactionId unique transaction tracking ID
     * @return set of installed FlowRule identifier strings
     */
    Set<String> installMonitorFlows(HostSecurityRecord host, String transactionId);

    /**
     * Installs isolation or quarantine flow rules permitting only DHCP, DNS, and controller communication.
     *
     * @param host target host record
     * @param transactionId unique transaction tracking ID
     * @return set of installed FlowRule identifier strings
     */
    Set<String> installQuarantineFlows(HostSecurityRecord host, String transactionId);

    /**
     * Installs isolation or quarantine flow rules preserving the specific ActionProfile
     * (QUARANTINE vs TOTAL_ISOLATION).
     */
    default Set<String> installQuarantineFlows(HostSecurityRecord host, ActionProfile profile, String transactionId) {
        return installQuarantineFlows(host, transactionId);
    }

    /**
     * Removes all security enforcement flow rules associated with the specified MAC address.
     *
     * @param mac MAC address string
     * @return count of removed flow rules
     */
    int removeAllFlows(String mac, String deviceId);

    /**
     * Removes a specific flow rule by its identifier string.
     *
     * @param flowId string representation of the FlowId
     * @return true if successfully withdrawn, false otherwise
     */
    boolean removeFlowById(String flowId);

    /**
     * Verifies that the specified set of flow IDs actively exist in the switch data plane.
     *
     * @param flowIds set of expected FlowId strings
     * @return true if all specified flows exist in active switch flow tables, false otherwise
     */
    boolean verifyFlowsExist(Set<String> flowIds);
}

package org.sdnsentinel.security.service;

import org.onosproject.event.ListenerService;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.model.EnforcementRequest;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.HostSecurityRecord;

import java.util.List;

/**
 * Top-level OSGi service interface for the SDN Sentinel Security Platform.
 * Exposes core enforcement submission, host queries, and event subscription to REST APIs and CLI commands.
 */
public interface SecurityService extends ListenerService<SecurityEvent, SecurityListener> {

    /**
     * Submits an asynchronous or synchronous security enforcement request for an endpoint.
     *
     * @param request EnforcementRequest containing MAC, IP, action, profile, trust score, and reason
     * @return EnforcementResponse with transaction ID, correlation ID, and execution status
     */
    EnforcementResponse submitEnforcement(EnforcementRequest request);

    /**
     * Retrieves the host security record for a specific MAC address.
     *
     * @param mac MAC address string
     * @return HostSecurityRecord if tracked, or null
     */
    HostSecurityRecord getHostRecord(String mac);

    /**
     * Retrieves all tracked host records across the network.
     *
     * @return list of all tracked host records
     */
    List<HostSecurityRecord> getAllHostRecords();

    /**
     * Clears all active security rules (flows, meters, intents) for a specific host and resets its state to TRUSTED.
     *
     * @param mac MAC address string
     * @return true if successfully cleared, false otherwise
     */
    boolean clearHostEnforcement(String mac);

    /**
     * Clears all active security enforcements across the entire network fabric.
     *
     * @return count of hosts cleared
     */
    int clearAllEnforcements();

    /**
     * Publishes a SecurityEvent across the ONOS EventBus to all registered SecurityListener subscribers.
     *
     * @param event SecurityEvent to publish
     */
    void publish(SecurityEvent event);
}

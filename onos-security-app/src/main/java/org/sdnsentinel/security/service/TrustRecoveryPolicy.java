package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostSecurityRecord;

/**
 * Policy governing how trust recovers over time for benign behavior.
 */
public interface TrustRecoveryPolicy {

    /**
     * Calculates the trust recovery increment based on host history and elapsed time.
     * @param record The current host security record.
     * @return the amount of trust to recover (e.g. 0.0 to 10.0).
     */
    double calculateRecovery(HostSecurityRecord record);
}

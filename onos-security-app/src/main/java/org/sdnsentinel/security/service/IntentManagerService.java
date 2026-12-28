package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostSecurityRecord;

import java.util.Set;

/**
 * Service interface managing topology-aware, persistent intent-based security policies
 * using ONOS IntentService for long-term quarantine isolation or baseline allow paths.
 * <p>
 * @Stage4ExtensionHook Stage 4/5 extension injection point for intent compilation and path reservation (`[STAGE-4/5-INSERTION-POINT]`).
 * @Stage5ExtensionHook Defines placeholder service contract for Stage 5 multi-domain cross-switch quarantine intent orchestration.
 */
public interface IntentManagerService {

    /**
     * Submits isolation or quarantine intents for an endpoint according to an ActionProfile.
     *
     * @param host target host record
     * @param profile target ActionProfile (QUARANTINE, OBSERVATION, TOTAL_ISOLATION)
     * @param transactionId unique transaction tracking ID
     * @return set of submitted Intent identifier strings
     */
    Set<String> submitIsolationIntents(HostSecurityRecord host, ActionProfile profile, String transactionId);

    /**
     * Submits baseline allow forwarding intents for a trusted endpoint across the fabric topology.
     *
     * @param host target host record
     * @param transactionId unique transaction tracking ID
     * @return set of submitted Intent identifier strings
     */
    Set<String> submitAllowIntents(HostSecurityRecord host, String transactionId);

    /**
     * Withdraws all security intents associated with the specified MAC address.
     *
     * @param mac MAC address string
     * @return count of withdrawn intents
     */
    int removeAllIntents(String mac);

    /**
     * Withdraws a specific intent by its string identifier.
     *
     * @param intentId string representation of the IntentKey or IntentId
     * @return true if successfully withdrawn, false otherwise
     */
    boolean removeIntentById(String intentId);

    /**
     * Verifies that all specified intents are in INSTALLED state in the IntentService.
     *
     * @param intentIds set of expected Intent ID strings
     * @return true if all intents are INSTALLED, false otherwise
     */
    boolean verifyIntentsInstalled(Set<String> intentIds);
}

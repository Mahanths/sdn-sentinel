package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PolicyDecision;

/**
 * Service interface for the event-driven Policy Engine within the SDN Sentinel architecture.
 * The PolicyEngine subscribes to SecurityEvents and evaluates pure policy decisions based on:
 * <ol>
 *   <li>ProtectedAssetsRegistry membership (infrastructure trust takes absolute priority)</li>
 *   <li>Current trust score thresholds derived from the PolicyCatalog</li>
 *   <li>Existing host state to prevent redundant policy re-application</li>
 * </ol>
 *
 * <p>The engine produces deterministic {@link PolicyDecision} outputs and delegates state mutation
 * exclusively to {@link SecurityStoreService#applyPolicy(PolicyDecision)}.</p>
 */
public interface PolicyEngineService {

    /**
     * Evaluates the appropriate PolicyDecision for a given host record.
     * This is a pure function: it reads host state and registry membership
     * but does NOT mutate any persistent state.
     *
     * @param record the current HostSecurityRecord snapshot
     * @return computed PolicyDecision, never null
     */
    PolicyDecision evaluate(HostSecurityRecord record);

    /**
     * Evaluates and applies (via SecurityStoreService) the appropriate policy for a host.
     * Combines evaluate() with applyPolicy() in a single idempotent operation.
     *
     * @param record the current HostSecurityRecord snapshot
     * @return true if state/policy was actually changed, false if suppressed (already correct)
     */
    boolean evaluateAndApply(HostSecurityRecord record);

    /**
     * Forces re-evaluation of all tracked hosts. Used during startup reconciliation
     * or after a configuration reload of the ProtectedAssetsRegistry.
     *
     * @return count of hosts whose policy was actually changed
     */
    int reconcileAll();

    /**
     * Returns the total number of policy evaluations performed since component activation.
     *
     * @return evaluation count
     */
    long getEvaluationCount();

    /**
     * Returns the total number of policy applications that were suppressed (no-op)
     * because the host already had the correct policy and state.
     *
     * @return suppression count
     */
    long getSuppressionCount();
}

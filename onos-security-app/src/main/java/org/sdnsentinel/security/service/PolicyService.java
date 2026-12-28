package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementRequest;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.SecurityState;

/**
 * Service interface governing the evaluation of endpoint security states, versioned policies,
 * conflict resolution, and the compilation of atomic ExecutionPlans.
 * <p>
 * @Stage4ExtensionHook Stage 4/5 extension injection point for dynamic policy compilation and conflict resolution (`[STAGE-4/5-INSERTION-POINT]`).
 * @Stage5ExtensionHook Defines placeholder service contract for Stage 5 intent-driven automated policy synthesis and lifecycle management.
 */
public interface PolicyService {

    /**
     * Evaluates the current state, trust score, and historical context of an endpoint,
     * determining the appropriate target SecurityState and Policy version.
     *
     * @param host target host record
     * @param request triggering enforcement request, or null if periodic re-evaluation
     * @return applicable Policy definition
     */
    Policy evaluatePolicy(HostSecurityRecord host, EnforcementRequest request);

    /**
     * Compiles an ExecutionPlan containing atomic cleanup and installation steps
     * to safely transition the endpoint to the target Policy state.
     *
     * @param host target host record
     * @param policy target policy to enforce
     * @param transactionId unique transaction tracking ID
     * @return compiled ExecutionPlan
     */
    ExecutionPlan compilePlan(HostSecurityRecord host, Policy policy, String transactionId);

    /**
     * Resolves priority conflicts between concurrent or overlapping enforcement requests
     * targeting the same endpoint.
     *
     * @param currentPolicy active policy currently enforced on the host
     * @param requestedAction newly requested action
     * @param requestedProfile newly requested action profile
     * @param priority command priority level
     * @return true if the new request overrides the current policy, false if rejected
     */
    boolean resolveConflict(Policy currentPolicy, String requestedAction, String requestedProfile, int priority);

    /**
     * Creates and registers a new versioned Policy definition in the system.
     *
     * @param targetState target SecurityState
     * @param actionProfile target ActionProfile
     * @param meterProfile target MeterProfile or null
     * @param trustMin minimum trust threshold
     * @param trustMax maximum trust threshold
     * @param description explanation of policy purpose
     * @return created Policy object
     */
    Policy createPolicy(SecurityState targetState, ActionProfile actionProfile, MeterProfile meterProfile,
                        float trustMin, float trustMax, String description);
}

package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.SimulationReport;

/**
 * Service interface governing the dry-run simulation, parallel group execution,
 * datapath verification, and atomic rollback of compiled ExecutionPlans across all managers.
 * <p>
 * @Stage4ExtensionHook Stage 4/5 extension injection point for multi-switch barrier synchronization (`[STAGE-4/5-INSERTION-POINT]`).
 * @Stage5ExtensionHook Defines placeholder service contract for Stage 5 automated closed-loop remediation and datapath verification.
 */
public interface EnforcementService {

    /**
     * Performs a pre-flight simulation of an ExecutionPlan without modifying the data plane,
     * validating protected asset restrictions, capacity, and expected outcomes.
     *
     * @param plan ExecutionPlan to simulate
     * @param host target host record
     * @return SimulationReport detailing impact and pass/fail status
     */
    SimulationReport simulate(ExecutionPlan plan, HostSecurityRecord host);

    /**
     * Executes an approved ExecutionPlan, orchestrating parallel cleanup, barrier sync,
     * parallel installation, read-back verification, and atomic rollback on failure.
     *
     * @param plan ExecutionPlan to execute
     * @param host target host record
     * @return EnforcementResponse describing final state, rule counts, and verification result
     */
    EnforcementResponse executePlan(ExecutionPlan plan, HostSecurityRecord host);

    /**
     * Re-verifies all active data plane flows, meters, and intents for the specified endpoint.
     *
     * @param host target host record
     * @return true if all recorded datapath rules exist and match desired state, false if drift detected
     */
    boolean verifyHostEnforcement(HostSecurityRecord host);

    /**
     * Executes the LIFO rollback stack for a failed or partially installed ExecutionPlan,
     * restoring the endpoint to its clean pre-execution datapath state.
     *
     * @param plan failed ExecutionPlan
     * @param host target host record
     * @param reason failure reason or verification error
     * @return true if rollback succeeded completely, false otherwise
     */
    boolean rollbackPlan(ExecutionPlan plan, HostSecurityRecord host, String reason);

    /**
     * Executes an enforcement transaction using the unified EnforcementContext envelope (`Rule 5.3`).
     *
     * @param context enforcement context containing execution ID and target state
     * @return resulting EnforcementResponse detailing verification and state transition
     */
    EnforcementResponse executeContext(org.sdnsentinel.security.model.EnforcementContext context);

    /**
     * Executes atomic rollback using the unified EnforcementContext envelope (`Rule 5.3`).
     *
     * @param context failed enforcement context
     * @return true if verified rollback succeeded cleanly (`verifyNoFlowsExist`), false otherwise
     */
    boolean rollbackContext(org.sdnsentinel.security.model.EnforcementContext context);

    /**
     * Executes atomic rollback with an explicit failure reason using the unified EnforcementContext envelope (`Rule 5.3`).
     *
     * @param context failed enforcement context
     * @param reason explanation or error trigger for the rollback
     * @return true if verified rollback succeeded cleanly (`verifyNoFlowsExist`), false otherwise
     */
    boolean rollbackContext(org.sdnsentinel.security.model.EnforcementContext context, String reason);

    /**
     * Attempts to cancel an active enforcement context or clean up hardware state (`Slice 6`).
     *
     * @param targetExecutionId target transaction execution ID
     * @param reason cancellation justification
     * @return true if canceled or cleared, false otherwise
     */
    default boolean cancelEnforcement(String targetExecutionId, String reason) {
        return false;
    }

    /**
     * Retrieves the current enforcement context and status.
     */
    default org.sdnsentinel.security.model.EnforcementContext getContext(String executionId) {
        return null;
    }
}

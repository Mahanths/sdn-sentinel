package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.model.ml.EvaluationResult;

/**
 * Handles state machine transitions (NEW -> INSPECTING -> NORMAL/BYPASS -> SUSPICIOUS -> ATTACK)
 * based on ML predictions. Isolates decision logic from packet processing.
 */
public interface FlowStateMachineService {

    /**
     * Processes a newly extracted ML context and applies state transitions.
     * Uses Isolation Forest as a gatekeeper before enforcing XGBoost predictions.
     *
     * @param context the complete flow context
     * @return the evaluation result containing success status and final state
     */
    EvaluationResult processMlEvaluation(FlowContext context);
    
    /**
     * Checks if the flow belongs to a destination currently under volumetric attack.
     * If so, instantly blocks the flow without running the ML models.
     */
    EvaluationResult evaluateVolumetricThreat(FlowContext context);
}

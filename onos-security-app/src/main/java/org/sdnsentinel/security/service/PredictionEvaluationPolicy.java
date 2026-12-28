package org.sdnsentinel.security.service;

import org.sdnsentinel.security.rest.dto.PredictionRequestDto;

/**
 * Evaluates the trust delta based on an ML prediction.
 */
public interface PredictionEvaluationPolicy {

    /**
     * Calculates the penalty or recovery (delta) to apply to a host's trust score.
     * @param prediction The incoming prediction.
     * @return the calculated delta to apply to the trust score (negative for penalty, positive for recovery).
     */
    double evaluateTrustDelta(PredictionRequestDto prediction);
}

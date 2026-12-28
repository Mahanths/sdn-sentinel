package org.sdnsentinel.security.impl.policy;

import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.AttackSeverityPolicy;
import org.sdnsentinel.security.service.PredictionEvaluationPolicy;

/**
 * Evaluates the trust delta based on the ML Prediction formula:
 * ΔT = C × A × S × P
 */
@Component(immediate = true, service = PredictionEvaluationPolicy.class)
public class PredictionEvaluationPolicyImpl implements PredictionEvaluationPolicy {

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected AttackSeverityPolicy severityPolicy;

    private static final double MIN_ATTACK_CONFIDENCE = 0.70;

    @Override
    public double evaluateTrustDelta(PredictionRequestDto prediction) {
        if (prediction == null) {
            return 0.0;
        }

        int pClass = prediction.getPredictedClass();
        double confidence = prediction.getConfidence();
        double rawAnomaly = prediction.getAnomalyScore();

        // Guard against non-finite or out-of-range inputs
        if (!Double.isFinite(confidence) || confidence < 0.0 || confidence > 1.0 || !Double.isFinite(rawAnomaly)) {
            return 0.0;
        }

        // If benign, there is no penalty (delta is 0)
        // Trust recovery is handled by TrustRecoveryPolicy separately in TrustManager
        if (pClass == 0 && !prediction.isOutlier()) {
            return 0.0; 
        }

        // Low-confidence gating: suppress trust penalties for uncertain attack predictions (< 0.70)
        if (pClass != 0 && confidence < MIN_ATTACK_CONFIDENCE) {
            return 0.0;
        }
        
        // Isolation Forest outputs negative scores for anomalies (outliers).
        // The more negative, the more anomalous.
        double anomalyMultiplier = 1.0;
        if (prediction.isOutlier() || rawAnomaly < 0) {
            anomalyMultiplier = 1.0 + Math.abs(rawAnomaly);
        }

        double severity = severityPolicy.severityWeight(pClass);
        double maxPenalty = severityPolicy.maximumPenalty(pClass);

        double penalty = confidence * anomalyMultiplier * severity * maxPenalty;

        // Return negative delta to indicate trust reduction
        return -penalty;
    }
}

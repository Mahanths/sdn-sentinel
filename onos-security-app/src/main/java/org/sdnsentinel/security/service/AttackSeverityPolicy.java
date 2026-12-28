package org.sdnsentinel.security.service;

/**
 * Policy defining the severity weight and maximum penalty for different attack classes.
 */
public interface AttackSeverityPolicy {

    /**
     * Gets the severity weight (0.0 to 1.0) for a given predicted attack class.
     * @param predictedClass The attack class ID from the ML model.
     * @return severity weight
     */
    double severityWeight(int predictedClass);

    /**
     * Gets the maximum trust penalty for a given predicted attack class.
     * @param predictedClass The attack class ID from the ML model.
     * @return maximum penalty
     */
    double maximumPenalty(int predictedClass);
}

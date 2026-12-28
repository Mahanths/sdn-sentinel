/**
 * Centralized ML semantic helpers.
 */

/**
 * Calculates the predicted-class confidence based on the prediction and raw attack probability.
 * 
 * @param {string} prediction - 'ATTACK' or 'BENIGN'
 * @param {number} rawAttackProbability - The raw probability of attack [0, 1]
 * @returns {number} The confidence of the predicted class [0, 1]
 */
export const getPredictedClassConfidence = (prediction, rawAttackProbability) => {
    // Treat invalid or missing values as 0 probability
    const pAttack = typeof rawAttackProbability === 'number' && !isNaN(rawAttackProbability) ? rawAttackProbability : 0;
    
    // clamp between 0 and 1
    const clampedPAttack = Math.max(0, Math.min(1, pAttack));

    if (prediction && prediction.toUpperCase().includes('BENIGN')) {
        return 1.0 - clampedPAttack;
    }
    return clampedPAttack;
};

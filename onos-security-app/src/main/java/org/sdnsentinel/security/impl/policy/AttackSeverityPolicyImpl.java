package org.sdnsentinel.security.impl.policy;

import org.osgi.service.component.annotations.Component;
import org.sdnsentinel.security.service.AttackSeverityPolicy;

import java.util.HashMap;
import java.util.Map;

/**
 * Default implementation of the AttackSeverityPolicy.
 */
@Component(immediate = true, service = AttackSeverityPolicy.class)
public class AttackSeverityPolicyImpl implements AttackSeverityPolicy {

    private final Map<Integer, Double> severityMap = new HashMap<>();
    private final Map<Integer, Double> penaltyMap = new HashMap<>();

    public AttackSeverityPolicyImpl() {
        // Class 0: Benign
        severityMap.put(0, 0.0);
        penaltyMap.put(0, 0.0);

        // Class 1: Port Scan (assuming 1 is Port Scan)
        severityMap.put(1, 0.50);
        penaltyMap.put(1, 20.0);

        // Class 2: DoS
        severityMap.put(2, 0.80);
        penaltyMap.put(2, 40.0);
        
        // Class 3: DDoS
        severityMap.put(3, 1.00);
        penaltyMap.put(3, 60.0);

        // Class 4: Botnet
        severityMap.put(4, 0.90);
        penaltyMap.put(4, 50.0);

        // Class 5: Brute Force
        severityMap.put(5, 0.70);
        penaltyMap.put(5, 30.0);
        
        // Class 6: Web Attack
        severityMap.put(6, 0.60);
        penaltyMap.put(6, 25.0);

        // Class 7: Data Exfiltration
        severityMap.put(7, 1.00);
        penaltyMap.put(7, 80.0);
    }

    @Override
    public double severityWeight(int predictedClass) {
        return severityMap.getOrDefault(predictedClass, 0.50); // Default unknown attacks to 0.5
    }

    @Override
    public double maximumPenalty(int predictedClass) {
        return penaltyMap.getOrDefault(predictedClass, 20.0); // Default penalty for unknown attacks
    }
}

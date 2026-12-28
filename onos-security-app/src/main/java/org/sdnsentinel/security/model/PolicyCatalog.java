package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Catalog of built-in and dynamically registered versioned security policies.
 * Provides thread-safe lookup and baseline defaults for the PolicyEngine.
 */
public class PolicyCatalog implements Serializable {
    private static final long serialVersionUID = 1L;

    public static final String INFRA_TRUSTED_ID = "POLICY_INFRA_TRUSTED";
    public static final String DEFAULT_MONITORED_ID = "POLICY_DEFAULT_MONITORED";
    public static final String RATE_LIMIT_5MBPS_ID = "POLICY_RATE_LIMIT_5MBPS";
    public static final String RATE_LIMIT_1MBPS_ID = "POLICY_RATE_LIMIT_1MBPS";
    public static final String RATE_LIMIT_512KBPS_ID = "POLICY_RATE_LIMIT_512KBPS";
    public static final String QUARANTINE_ID = "POLICY_QUARANTINE";
    public static final String BLOCKED_ID = "POLICY_BLOCKED";

    public static final Policy POLICY_INFRA_TRUSTED = new Policy(
            INFRA_TRUSTED_ID, 1, SecurityState.TRUSTED, ActionProfile.ALLOW_NORMAL, null,
            100.0f, 100.0f, System.currentTimeMillis(), "Protected Infrastructure Asset (Gateway, DHCP, DNS, Controller)"
    );

    public static final Policy POLICY_DEFAULT_MONITORED = new Policy(
            DEFAULT_MONITORED_ID, 1, SecurityState.TRUSTED, ActionProfile.ALLOW_NORMAL, null,
            80.0f, 100.0f, System.currentTimeMillis(), "Default baseline policy for trusted endpoints"
    );

    public static final Policy POLICY_RATE_LIMIT_5MBPS = new Policy(
            RATE_LIMIT_5MBPS_ID, 1, SecurityState.RATE_LIMITED, ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH,
            70.0f, 79.9f, System.currentTimeMillis(), "Rate-limited to 5Mbps"
    );
    
    public static final Policy POLICY_RATE_LIMIT_1MBPS = new Policy(
            RATE_LIMIT_1MBPS_ID, 1, SecurityState.RATE_LIMITED, ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM,
            60.0f, 69.9f, System.currentTimeMillis(), "Rate-limited to 1Mbps"
    );
    
    public static final Policy POLICY_RATE_LIMIT_512KBPS = new Policy(
            RATE_LIMIT_512KBPS_ID, 1, SecurityState.RATE_LIMITED, ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW,
            50.0f, 59.9f, System.currentTimeMillis(), "Rate-limited to 512Kbps"
    );

    public static final Policy POLICY_QUARANTINE = new Policy(
            QUARANTINE_ID, 1, SecurityState.ISOLATED, ActionProfile.QUARANTINE, null,
            30.0f, 49.9f, System.currentTimeMillis(), "Quarantined endpoint restricted from east-west communication"
    );

    public static final Policy POLICY_BLOCKED = new Policy(
            BLOCKED_ID, 1, SecurityState.BLOCKED, ActionProfile.HARD_BLOCK, null,
            0.0f, 29.9f, System.currentTimeMillis(), "Blocked endpoint exhibiting active attack or critical risk"
    );

    private final Map<String, Policy> policies = new ConcurrentHashMap<>();

    public PolicyCatalog() {
        registerPolicy(POLICY_INFRA_TRUSTED);
        registerPolicy(POLICY_DEFAULT_MONITORED);
        registerPolicy(POLICY_RATE_LIMIT_5MBPS);
        registerPolicy(POLICY_RATE_LIMIT_1MBPS);
        registerPolicy(POLICY_RATE_LIMIT_512KBPS);
        registerPolicy(POLICY_QUARANTINE);
        registerPolicy(POLICY_BLOCKED);
    }

    public void registerPolicy(Policy policy) {
        if (policy != null && policy.getPolicyId() != null) {
            policies.put(policy.getPolicyId(), policy);
        }
    }

    public Policy getPolicy(String policyId) {
        if (policyId == null) {
            return POLICY_DEFAULT_MONITORED;
        }
        return policies.getOrDefault(policyId, POLICY_DEFAULT_MONITORED);
    }

    public Policy getPolicyForTrustScore(float trustScore, boolean isProtected) {
        if (isProtected) {
            return POLICY_INFRA_TRUSTED;
        }
        if (trustScore >= 80.0f) {
            return POLICY_DEFAULT_MONITORED;
        } else if (trustScore >= 70.0f) {
            return POLICY_RATE_LIMIT_5MBPS;
        } else if (trustScore >= 60.0f) {
            return POLICY_RATE_LIMIT_1MBPS;
        } else if (trustScore >= 50.0f) {
            return POLICY_RATE_LIMIT_512KBPS;
        } else if (trustScore >= 30.0f) {
            return POLICY_QUARANTINE;
        } else {
            return POLICY_BLOCKED;
        }
    }

    public List<Policy> getAllPolicies() {
        return Collections.unmodifiableList(new ArrayList<>(policies.values()));
    }

    public int size() {
        return policies.size();
    }
}

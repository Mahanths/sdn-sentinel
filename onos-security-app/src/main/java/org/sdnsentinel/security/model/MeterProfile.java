package org.sdnsentinel.security.model;

import org.sdnsentinel.security.SecurityConstants;

/**
 * Defines standard rate-limiting profiles (tiers) for endpoints in the RATE_LIMITED state.
 */
public enum MeterProfile {
    /** Severe rate limit for hosts exhibiting high risk or low trust (20-29). */
    LOW(SecurityConstants.RATE_LOW_KBPS),

    /** Moderate rate limit for hosts exhibiting medium risk (30-39). */
    MEDIUM(SecurityConstants.RATE_MEDIUM_KBPS),

    /** Light rate limit for hosts exhibiting minor risk or early trust drop (40-49). */
    HIGH(SecurityConstants.RATE_HIGH_KBPS);

    private final int rateKbps;

    MeterProfile(int rateKbps) {
        this.rateKbps = rateKbps;
    }

    /**
     * Gets the rate limit in kilobits per second.
     *
     * @return rate in kbps
     */
    public int getRateKbps() {
        return rateKbps;
    }
}

package org.sdnsentinel.security.command;

import org.sdnsentinel.security.model.MeterProfile;

/**
 * Command requesting the bandwidth throttling (rate limiting) of an endpoint according to a MeterProfile.
 */
public class RateLimitCommand extends SecurityCommand {
    private static final long serialVersionUID = 1L;

    private final MeterProfile profile;
    private final String reason;

    public RateLimitCommand(String transactionId, String correlationId, String mac, String ip,
                            String source, int priority, MeterProfile profile, String reason) {
        super(transactionId, correlationId, mac, ip, source, priority);
        this.profile = profile;
        this.reason = reason;
    }

    public MeterProfile getProfile() { return profile; }
    public String getReason() { return reason; }

    @Override
    public String getCommandType() {
        return "RateLimitCommand";
    }
}

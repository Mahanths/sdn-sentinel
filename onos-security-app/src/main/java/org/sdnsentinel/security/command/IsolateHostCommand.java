package org.sdnsentinel.security.command;

import org.sdnsentinel.security.model.ActionProfile;

/**
 * Command requesting the network isolation of an endpoint according to an ActionProfile
 * (e.g., QUARANTINE, OBSERVATION, TOTAL_ISOLATION).
 */
public class IsolateHostCommand extends SecurityCommand {
    private static final long serialVersionUID = 1L;

    private final ActionProfile profile;
    private final String reason;

    public IsolateHostCommand(String transactionId, String correlationId, String mac, String ip,
                              String source, int priority, ActionProfile profile, String reason) {
        super(transactionId, correlationId, mac, ip, source, priority);
        this.profile = profile;
        this.reason = reason;
    }

    public ActionProfile getProfile() { return profile; }
    public String getReason() { return reason; }

    @Override
    public String getCommandType() {
        return "IsolateHostCommand";
    }
}

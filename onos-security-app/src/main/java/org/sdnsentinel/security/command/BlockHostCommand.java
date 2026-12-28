package org.sdnsentinel.security.command;

import org.sdnsentinel.security.model.ActionProfile;

/**
 * Command requesting the immediate blockage of an endpoint according to an ActionProfile.
 */
public class BlockHostCommand extends SecurityCommand {
    private static final long serialVersionUID = 1L;

    private final ActionProfile profile;
    private final String reason;

    public BlockHostCommand(String transactionId, String correlationId, String mac, String ip,
                            String source, int priority, ActionProfile profile, String reason) {
        super(transactionId, correlationId, mac, ip, source, priority);
        this.profile = profile;
        this.reason = reason;
    }

    public ActionProfile getProfile() { return profile; }
    public String getReason() { return reason; }

    @Override
    public String getCommandType() {
        return "BlockHostCommand";
    }
}

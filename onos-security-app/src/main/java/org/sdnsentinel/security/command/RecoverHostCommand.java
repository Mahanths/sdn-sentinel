package org.sdnsentinel.security.command;

/**
 * Command requesting the transition of a previously BLOCKED endpoint to the RECOVERING state
 * after passing its configured recovery timeout without further attacks.
 */
public class RecoverHostCommand extends SecurityCommand {
    private static final long serialVersionUID = 1L;

    private final String reason;

    public RecoverHostCommand(String transactionId, String correlationId, String mac, String ip,
                              String source, int priority, String reason) {
        super(transactionId, correlationId, mac, ip, source, priority);
        this.reason = reason;
    }

    public String getReason() { return reason; }

    @Override
    public String getCommandType() {
        return "RecoverHostCommand";
    }
}

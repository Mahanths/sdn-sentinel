package org.sdnsentinel.security.command;

/**
 * Command requesting the restoration of normal forwarding (ALLOW_NORMAL) for an endpoint.
 */
public class AllowHostCommand extends SecurityCommand {
    private static final long serialVersionUID = 1L;

    private final String reason;

    public AllowHostCommand(String transactionId, String correlationId, String mac, String ip,
                            String source, int priority, String reason) {
        super(transactionId, correlationId, mac, ip, source, priority);
        this.reason = reason;
    }

    public String getReason() { return reason; }

    @Override
    public String getCommandType() {
        return "AllowHostCommand";
    }
}

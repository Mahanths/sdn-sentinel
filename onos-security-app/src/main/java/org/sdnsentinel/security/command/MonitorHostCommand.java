package org.sdnsentinel.security.command;

/**
 * Command requesting the transition of an endpoint to the MONITORED state for close observation.
 */
public class MonitorHostCommand extends SecurityCommand {
    private static final long serialVersionUID = 1L;

    private final String reason;

    public MonitorHostCommand(String transactionId, String correlationId, String mac, String ip,
                              String source, int priority, String reason) {
        super(transactionId, correlationId, mac, ip, source, priority);
        this.reason = reason;
    }

    public String getReason() { return reason; }

    @Override
    public String getCommandType() {
        return "MonitorHostCommand";
    }
}

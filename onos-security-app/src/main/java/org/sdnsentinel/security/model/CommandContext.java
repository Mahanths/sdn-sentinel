package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

import org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics;
import org.sdnsentinel.security.telemetry.TimingRecorder;

/**
 * Immutable execution context (`Sub-Slice 6.4B` & `Rule 4`) wrapping an operator enforcement request.
 * Transports verified operator attribution, role privileges, client origin IP, and cryptographic command checksum
 * across the enforcement pipeline for replay detection (`ERR_CMD_003` & `Invariant 9`).
 */
public final class CommandContext implements Serializable, TimingRecorder.TelemetryCarrier {

    private static final long serialVersionUID = 1L;

    private final String operator;
    private final String ticketToken;
    private final OperatorRole role;
    private final String sourceIp;
    private final String commandChecksum;
    private final long timestampMs;
    private final transient TransactionTimingMetrics.Builder telemetryBuilder;

    private CommandContext(String operator,
                           String ticketToken,
                           OperatorRole role,
                           String sourceIp,
                           String commandChecksum,
                           long timestampMs,
                           TransactionTimingMetrics.Builder telemetryBuilder) {
        this.operator = Objects.requireNonNull(operator, "operator cannot be null").trim();
        this.ticketToken = Objects.requireNonNull(ticketToken, "ticketToken cannot be null").trim();
        this.role = Objects.requireNonNull(role, "role cannot be null");
        this.sourceIp = sourceIp != null ? sourceIp.trim() : "127.0.0.1";
        this.commandChecksum = Objects.requireNonNull(commandChecksum, "commandChecksum cannot be null").trim();
        this.timestampMs = timestampMs > 0 ? timestampMs : System.currentTimeMillis();
        this.telemetryBuilder = telemetryBuilder;
    }

    /**
     * Static factory creating a new immutable {@link CommandContext}.
     *
     * @param operator operator identity string
     * @param ticketToken authentication ticket
     * @param role assigned operator role
     * @param sourceIp client origin IP address
     * @param commandChecksum payload cryptographic hash/checksum
     * @return new immutable context
     */
    public static CommandContext of(String operator,
                                    String ticketToken,
                                    OperatorRole role,
                                    String sourceIp,
                                    String commandChecksum) {
        return new CommandContext(operator, ticketToken, role, sourceIp, commandChecksum, System.currentTimeMillis(), null);
    }

    /**
     * Static factory creating a new immutable {@link CommandContext} with explicit timestamp.
     */
    public static CommandContext of(String operator,
                                    String ticketToken,
                                    OperatorRole role,
                                    String sourceIp,
                                    String commandChecksum,
                                    long timestampMs) {
        return new CommandContext(operator, ticketToken, role, sourceIp, commandChecksum, timestampMs, null);
    }

    public CommandContext withTelemetry(TransactionTimingMetrics.Builder builder) {
        return new CommandContext(operator, ticketToken, role, sourceIp, commandChecksum, timestampMs, builder);
    }

    @Override
    public TransactionTimingMetrics.Builder getTimingBuilder() {
        return telemetryBuilder;
    }

    public String getOperator() { return operator; }
    public String getTicketToken() { return ticketToken; }
    public OperatorRole getRole() { return role; }
    public String getSourceIp() { return sourceIp; }
    public String getCommandChecksum() { return commandChecksum; }
    public long getTimestampMs() { return timestampMs; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CommandContext that = (CommandContext) o;
        return timestampMs == that.timestampMs &&
               operator.equals(that.operator) &&
               ticketToken.equals(that.ticketToken) &&
               role == that.role &&
               sourceIp.equals(that.sourceIp) &&
               commandChecksum.equals(that.commandChecksum);
    }

    @Override
    public int hashCode() {
        return Objects.hash(operator, ticketToken, role, sourceIp, commandChecksum, timestampMs);
    }

    @Override
    public String toString() {
        return String.format("CommandContext{op='%s', role=%s, ip='%s', checksum='%s', ts=%d}",
                operator, role, sourceIp, commandChecksum, timestampMs);
    }
}

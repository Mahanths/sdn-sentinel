package org.sdnsentinel.security.service.command;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable milestone timestamp tracker for {@link EnforcementCommand} instances (`Refinement 3`).
 * Allows precise latency profiling across validation, queuing, and dispatch phases.
 */
public final class CommandTimestamps implements Serializable {

    private static final long serialVersionUID = 1L;

    private final long receivedAt;
    private final long validatedAt;
    private final long queuedAt;
    private final long dispatchedAt;
    private final long completedAt;

    public CommandTimestamps(long receivedAt, long validatedAt, long queuedAt, long dispatchedAt, long completedAt) {
        this.receivedAt = receivedAt > 0 ? receivedAt : System.currentTimeMillis();
        this.validatedAt = validatedAt;
        this.queuedAt = queuedAt;
        this.dispatchedAt = dispatchedAt;
        this.completedAt = completedAt;
    }

    public static CommandTimestamps initial() {
        return new CommandTimestamps(System.currentTimeMillis(), 0, 0, 0, 0);
    }

    public static CommandTimestamps initial(long receivedAt) {
        return new CommandTimestamps(receivedAt, 0, 0, 0, 0);
    }

    public CommandTimestamps withValidatedAt(long timestamp) {
        return new CommandTimestamps(this.receivedAt, timestamp > 0 ? timestamp : System.currentTimeMillis(), this.queuedAt, this.dispatchedAt, this.completedAt);
    }

    public CommandTimestamps withQueuedAt(long timestamp) {
        return new CommandTimestamps(this.receivedAt, this.validatedAt, timestamp > 0 ? timestamp : System.currentTimeMillis(), this.dispatchedAt, this.completedAt);
    }

    public CommandTimestamps withDispatchedAt(long timestamp) {
        return new CommandTimestamps(this.receivedAt, this.validatedAt, this.queuedAt, timestamp > 0 ? timestamp : System.currentTimeMillis(), this.completedAt);
    }

    public CommandTimestamps withCompletedAt(long timestamp) {
        return new CommandTimestamps(this.receivedAt, this.validatedAt, this.queuedAt, this.dispatchedAt, timestamp > 0 ? timestamp : System.currentTimeMillis());
    }

    public long getReceivedAt() { return receivedAt; }
    public long getValidatedAt() { return validatedAt; }
    public long getQueuedAt() { return queuedAt; }
    public long getDispatchedAt() { return dispatchedAt; }
    public long getCompletedAt() { return completedAt; }

    public long getValidationLatencyMs() {
        return (validatedAt > 0 && receivedAt > 0) ? (validatedAt - receivedAt) : 0;
    }

    public long getDispatchLatencyMs() {
        return (dispatchedAt > 0 && receivedAt > 0) ? (dispatchedAt - receivedAt) : 0;
    }

    public long getTotalCommandLatencyMs() {
        return (completedAt > 0 && receivedAt > 0) ? (completedAt - receivedAt) : 0;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CommandTimestamps that = (CommandTimestamps) o;
        return receivedAt == that.receivedAt &&
               validatedAt == that.validatedAt &&
               queuedAt == that.queuedAt &&
               dispatchedAt == that.dispatchedAt &&
               completedAt == that.completedAt;
    }

    @Override
    public int hashCode() {
        return Objects.hash(receivedAt, validatedAt, queuedAt, dispatchedAt, completedAt);
    }

    @Override
    public String toString() {
        return String.format("CommandTimestamps{rx=%d, val=%d, q=%d, disp=%d, comp=%d}",
                receivedAt, validatedAt, queuedAt, dispatchedAt, completedAt);
    }
}

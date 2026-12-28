package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for asset configuration reloads (`POST /onos/v1/security/assets/reload`).
 */
public final class ReloadResultDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final boolean success;
    private final String state;
    private final String message;
    private final long timestamp;

    public ReloadResultDto() {
        this.success = false;
        this.state = "ERROR";
        this.message = "";
        this.timestamp = 0L;
    }

    public ReloadResultDto(boolean success, String state, String message, long timestamp) {
        this.success = success;
        this.state = state != null ? state : "ERROR";
        this.message = message != null ? message : "";
        this.timestamp = timestamp;
    }

    public static ReloadResultDto of(boolean success, String state, String message) {
        return new ReloadResultDto(success, state, message, System.currentTimeMillis());
    }

    public boolean isSuccess() { return success; }
    public String getState() { return state; }
    public String getMessage() { return message; }
    public long getTimestamp() { return timestamp; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ReloadResultDto that = (ReloadResultDto) o;
        return success == that.success &&
               timestamp == that.timestamp &&
               Objects.equals(state, that.state) &&
               Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(success, state, message, timestamp);
    }
}

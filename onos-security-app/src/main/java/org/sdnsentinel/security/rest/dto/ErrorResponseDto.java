package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Standardized API error response payload for all SDN Sentinel REST endpoints (/onos/v1/security/*).
 * Guaranteed contract: timestamp, status, error, and path.
 */
public final class ErrorResponseDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final long timestamp;
    private final int status;
    private final String error;
    private final String path;

    /**
     * Default constructor for Jackson serialization/deserialization.
     */
    public ErrorResponseDto() {
        this.timestamp = 0L;
        this.status = 0;
        this.error = "";
        this.path = "";
    }

    public ErrorResponseDto(long timestamp, int status, String error, String path) {
        this.timestamp = timestamp;
        this.status = status;
        this.error = error != null ? error : "";
        this.path = path != null ? path : "";
    }

    public static ErrorResponseDto of(int status, String error, String path) {
        return new ErrorResponseDto(System.currentTimeMillis(), status, error, path);
    }

    public long getTimestamp() { return timestamp; }
    public int getStatus() { return status; }
    public String getError() { return error; }
    public String getPath() { return path; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ErrorResponseDto that = (ErrorResponseDto) o;
        return status == that.status &&
               Objects.equals(error, that.error) &&
               Objects.equals(path, that.path);
    }

    @Override
    public int hashCode() {
        return Objects.hash(status, error, path);
    }
}

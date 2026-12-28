package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for simple health check (`GET /onos/v1/security/health`).
 * Returns UP, DEGRADED, or DOWN without exposing internal diagnostic breakdowns.
 */
public final class HealthStatusDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String status;

    public HealthStatusDto() {
        this.status = "DOWN";
    }

    public HealthStatusDto(String status) {
        this.status = status != null ? status : "DOWN";
    }

    public static HealthStatusDto of(String status) {
        return new HealthStatusDto(status);
    }

    public String getStatus() { return status; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HealthStatusDto that = (HealthStatusDto) o;
        return Objects.equals(status, that.status);
    }

    @Override
    public int hashCode() {
        return Objects.hash(status);
    }
}

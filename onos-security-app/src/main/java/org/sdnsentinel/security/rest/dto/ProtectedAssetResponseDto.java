package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for protected infrastructure assets (`GET /onos/v1/security/assets/*`).
 * Strictly contract-only: excludes internal persistent storage structures and Atomix keys.
 */
public final class ProtectedAssetResponseDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String assetId;
    private final String macAddress;
    private final String ipAddress;
    private final String vlanId;
    private final String assetType;
    private final String description;

    public ProtectedAssetResponseDto() {
        this.assetId = "";
        this.macAddress = "";
        this.ipAddress = "";
        this.vlanId = "None";
        this.assetType = "CRITICAL_HOST";
        this.description = "";
    }

    public ProtectedAssetResponseDto(String assetId, String macAddress, String vlanId, String assetType, String description) {
        this(assetId, macAddress, "", vlanId, assetType, description);
    }

    public ProtectedAssetResponseDto(String assetId, String macAddress, String ipAddress, String vlanId, String assetType, String description) {
        this.assetId = assetId != null ? assetId : "";
        this.macAddress = macAddress != null ? macAddress : "";
        this.ipAddress = ipAddress != null ? ipAddress : "";
        this.vlanId = vlanId != null ? vlanId : "None";
        this.assetType = assetType != null ? assetType : "CRITICAL_HOST";
        this.description = description != null ? description : "";
    }

    public String getAssetId() { return assetId; }
    public String getMacAddress() { return macAddress; }
    public String getIpAddress() { return ipAddress; }
    public String getVlanId() { return vlanId; }
    public String getAssetType() { return assetType; }
    public String getDescription() { return description; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ProtectedAssetResponseDto that = (ProtectedAssetResponseDto) o;
        return Objects.equals(assetId, that.assetId) &&
               Objects.equals(macAddress, that.macAddress) &&
               Objects.equals(ipAddress, that.ipAddress) &&
               Objects.equals(vlanId, that.vlanId) &&
               Objects.equals(assetType, that.assetType) &&
               Objects.equals(description, that.description);
    }

    @Override
    public int hashCode() {
        return Objects.hash(assetId, macAddress, ipAddress, vlanId, assetType, description);
    }
}

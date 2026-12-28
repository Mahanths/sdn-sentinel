package org.sdnsentinel.security.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable domain entity enclosing a critical infrastructure asset protected by SDN Sentinel.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class ProtectedAsset implements Serializable {

    private static final long serialVersionUID = 1L;

    private final String assetId;
    private final AssetType type;
    private final String macAddress;
    private final String ipAddress;
    private final String vlanId;
    private final boolean immutable;
    private final String policyId;
    private final String description;

    // Default constructor for serialization (Kryo / Jackson)
    private ProtectedAsset() {
        this.assetId = null;
        this.type = AssetType.GATEWAY_MAC;
        this.macAddress = null;
        this.ipAddress = null;
        this.vlanId = "VLAN-1";
        this.immutable = true;
        this.policyId = "POLICY_INFRA_TRUSTED";
        this.description = "";
    }

    @JsonCreator
    public ProtectedAsset(@JsonProperty("assetId") String assetId,
                          @JsonProperty("type") AssetType type,
                          @JsonProperty("macAddress") String macAddress,
                          @JsonProperty("ipAddress") String ipAddress,
                          @JsonProperty("vlanId") String vlanId,
                          @JsonProperty("immutable") boolean immutable,
                          @JsonProperty("policyId") String policyId,
                          @JsonProperty("description") String description) {
        this.assetId = assetId;
        this.type = type != null ? type : AssetType.GATEWAY_MAC;
        this.macAddress = macAddress != null ? macAddress.toUpperCase() : null;
        this.ipAddress = ipAddress;
        this.vlanId = (vlanId != null && !vlanId.trim().isEmpty()) ? vlanId.trim() : "VLAN-1";
        this.immutable = immutable;
        this.policyId = (policyId != null && !policyId.trim().isEmpty()) ? policyId.trim() : "POLICY_INFRA_TRUSTED";
        this.description = description != null ? description : "";
    }

    public static Builder builder() {
        return new Builder();
    }

    public String getAssetId() {
        return assetId;
    }

    public AssetType getType() {
        return type;
    }

    public String getMacAddress() {
        return macAddress;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getVlanId() {
        return vlanId;
    }

    public boolean isImmutable() {
        return immutable;
    }

    public String getPolicyId() {
        return policyId;
    }

    public String getDescription() {
        return description;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ProtectedAsset that = (ProtectedAsset) o;
        return immutable == that.immutable &&
                Objects.equals(assetId, that.assetId) &&
                type == that.type &&
                Objects.equals(macAddress, that.macAddress) &&
                Objects.equals(ipAddress, that.ipAddress) &&
                Objects.equals(vlanId, that.vlanId) &&
                Objects.equals(policyId, that.policyId) &&
                Objects.equals(description, that.description);
    }

    @Override
    public int hashCode() {
        return Objects.hash(assetId, type, macAddress, ipAddress, vlanId, immutable, policyId, description);
    }

    @Override
    public String toString() {
        return "ProtectedAsset{" +
                "assetId='" + assetId + '\'' +
                ", type=" + type +
                ", macAddress='" + macAddress + '\'' +
                ", ipAddress='" + ipAddress + '\'' +
                ", vlanId='" + vlanId + '\'' +
                ", immutable=" + immutable +
                ", policyId='" + policyId + '\'' +
                ", description='" + description + '\'' +
                '}';
    }

    public static class Builder {
        private String assetId;
        private AssetType type = AssetType.GATEWAY_MAC;
        private String macAddress;
        private String ipAddress;
        private String vlanId = "VLAN-1";
        private boolean immutable = true;
        private String policyId = "POLICY_INFRA_TRUSTED";
        private String description = "";

        public Builder assetId(String assetId) {
            this.assetId = assetId;
            return this;
        }

        public Builder type(AssetType type) {
            if (type != null) this.type = type;
            return this;
        }

        public Builder macAddress(String macAddress) {
            this.macAddress = macAddress;
            return this;
        }

        public Builder ipAddress(String ipAddress) {
            this.ipAddress = ipAddress;
            return this;
        }

        public Builder vlanId(String vlanId) {
            if (vlanId != null && !vlanId.trim().isEmpty()) this.vlanId = vlanId.trim();
            return this;
        }

        public Builder immutable(boolean immutable) {
            this.immutable = immutable;
            return this;
        }

        public Builder policyId(String policyId) {
            if (policyId != null && !policyId.trim().isEmpty()) this.policyId = policyId.trim();
            return this;
        }

        public Builder description(String description) {
            if (description != null) this.description = description;
            return this;
        }

        public ProtectedAsset build() {
            return new ProtectedAsset(assetId, type, macAddress, ipAddress, vlanId, immutable, policyId, description);
        }
    }
}

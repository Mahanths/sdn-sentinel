package org.sdnsentinel.security.rest.mapper;

import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.rest.dto.HostResponseDto;
import org.sdnsentinel.security.rest.dto.PolicyDecisionDto;
import org.sdnsentinel.security.rest.dto.PolicyDto;
import org.sdnsentinel.security.rest.dto.ProtectedAssetResponseDto;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Strictly one-way domain-to-DTO mapper (`Domain -> DTO`).
 * Enforces contract boundary isolation by preventing persistence semantics from leaking into REST
 * and avoiding `DTO -> Domain` mappings on read-oriented or delegation-only endpoints.
 */
public final class DtoMapper {

    private DtoMapper() {
        // Private constructor for utility class
    }

    /**
     * Maps an internal {@link HostSecurityRecord} to a clean public {@link HostResponseDto}.
     */
    public static HostResponseDto toDto(HostSecurityRecord record) {
        if (record == null) {
            return null;
        }
        return new HostResponseDto(
                record.getMac(),
                record.getIp(),
                "None", // VLAN is always normalized to "None" per domain invariant
                record.getSwitchId(),
                record.getPortNumber(),
                record.getManufacturer(),
                record.getDeviceType(),
                record.getRole(),
                record.getTrustScore(),
                record.getBehaviourScore(),
                record.getRiskScore(),
                record.getCurrentState() != null ? record.getCurrentState().name() : "UNKNOWN",
                record.getAssignedPolicyId(),
                record.getFirstSeen(),
                record.getLastSeen(),
                record.getConnectionCount()
        );
    }

    /**
     * Maps a collection of internal {@link HostSecurityRecord} instances to DTOs.
     */
    public static List<HostResponseDto> toHostDtoList(Collection<HostSecurityRecord> records) {
        if (records == null || records.isEmpty()) {
            return Collections.emptyList();
        }
        List<HostResponseDto> dtoList = new ArrayList<>(records.size());
        for (HostSecurityRecord record : records) {
            HostResponseDto dto = toDto(record);
            if (dto != null) {
                dtoList.add(dto);
            }
        }
        return dtoList;
    }

    /**
     * Maps an internal {@link ProtectedAsset} to a clean public {@link ProtectedAssetResponseDto}.
     */
    public static ProtectedAssetResponseDto toDto(ProtectedAsset asset) {
        if (asset == null) {
            return null;
        }
        return new ProtectedAssetResponseDto(
                asset.getAssetId(),
                asset.getMacAddress(),
                asset.getIpAddress(),
                asset.getVlanId(),
                asset.getType() != null ? asset.getType().name() : "CRITICAL_HOST",
                asset.getDescription()
        );
    }

    /**
     * Maps a collection of internal {@link ProtectedAsset} instances to DTOs.
     */
    public static List<ProtectedAssetResponseDto> toAssetDtoList(Collection<ProtectedAsset> assets) {
        if (assets == null || assets.isEmpty()) {
            return Collections.emptyList();
        }
        List<ProtectedAssetResponseDto> dtoList = new ArrayList<>(assets.size());
        for (ProtectedAsset asset : assets) {
            ProtectedAssetResponseDto dto = toDto(asset);
            if (dto != null) {
                dtoList.add(dto);
            }
        }
        return dtoList;
    }

    /**
     * Maps an internal {@link PolicyDecision} to a clean public {@link PolicyDecisionDto}.
     */
    public static PolicyDecisionDto toDto(PolicyDecision decision) {
        if (decision == null) {
            return null;
        }
        String correlationId = (decision.getMacAddress() != null ? decision.getMacAddress() : "UNKNOWN")
                + "/" + (decision.getVlanId() != null ? decision.getVlanId() : "None");
        return new PolicyDecisionDto(
                decision.getPolicyId(),
                decision.getTargetState() != null ? decision.getTargetState().name() : "UNKNOWN",
                decision.getReason(),
                correlationId
        );
    }

    /**
     * Maps an internal {@link Policy} to a clean public {@link PolicyDto}.
     */
    public static PolicyDto toDto(Policy policy) {
        return toPolicyDto(policy);
    }

    /**
     * Maps an internal {@link Policy} to a clean public {@link PolicyDto}.
     */
    public static PolicyDto toPolicyDto(Policy policy) {
        if (policy == null) {
            return null;
        }
        return new PolicyDto(
                policy.getPolicyId(),
                policy.getVersion(),
                policy.getTargetState() != null ? policy.getTargetState().name() : "UNKNOWN",
                policy.getActionProfile() != null ? policy.getActionProfile().name() : "ALLOW_NORMAL",
                policy.getMeterProfile() != null ? policy.getMeterProfile().name() : null,
                policy.getTrustMin(),
                policy.getTrustMax(),
                policy.getCreatedAt(),
                policy.getDescription()
        );
    }

    /**
     * Maps a collection of internal {@link Policy} instances to DTOs.
     */
    public static List<PolicyDto> toPolicyDtoList(Collection<Policy> policies) {
        if (policies == null || policies.isEmpty()) {
            return Collections.emptyList();
        }
        List<PolicyDto> dtoList = new ArrayList<>(policies.size());
        for (Policy policy : policies) {
            PolicyDto dto = toPolicyDto(policy);
            if (dto != null) {
                dtoList.add(dto);
            }
        }
        return dtoList;
    }
}

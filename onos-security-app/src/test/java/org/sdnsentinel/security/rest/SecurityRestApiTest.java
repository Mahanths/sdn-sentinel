package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.exception.ConfigurationException;
import org.sdnsentinel.security.exception.PolicyException;
import org.sdnsentinel.security.exception.SecurityException;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.ErrorResponseDto;
import org.sdnsentinel.security.rest.dto.HealthDetailsDto;
import org.sdnsentinel.security.rest.dto.HealthStatusDto;
import org.sdnsentinel.security.rest.dto.HostResponseDto;
import org.sdnsentinel.security.rest.dto.PolicyDecisionDto;
import org.sdnsentinel.security.rest.dto.PolicyDto;
import org.sdnsentinel.security.rest.dto.ProtectedAssetResponseDto;
import org.sdnsentinel.security.rest.dto.ReloadResultDto;
import org.sdnsentinel.security.rest.exception.SecurityExceptionMapper;
import org.sdnsentinel.security.rest.mapper.DtoMapper;

import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.Response;
import java.io.IOException;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying SDN Sentinel REST API DTO serialization, one-way DtoMapper contracts,
 * global SecurityExceptionMapper HTTP status codes, and endpoint invariants.
 */
public class SecurityRestApiTest {

    private ObjectMapper mapper;
    private SecurityExceptionMapper exceptionMapper;

    @Before
    public void setUp() {
        mapper = new ObjectMapper();
        exceptionMapper = new SecurityExceptionMapper();
    }

    @Test
    public void testDtoSerializationAndEquality() throws IOException {
        ErrorResponseDto error1 = ErrorResponseDto.of(400, "Bad Request", "/test");
        String json = mapper.writeValueAsString(error1);
        ErrorResponseDto error2 = mapper.readValue(json, ErrorResponseDto.class);
        assertEquals(error1, error2);

        HostResponseDto host = new HostResponseDto("00:11:22:33:44:55", "10.0.0.1", "None",
                "of:0000000000000001", "1", "Intel", "Server", "Infrastructure",
                100.0f, 100.0f, 0.0f, "MONITORED", "POLICY_INFRA_TRUSTED", 1000L, 2000L, 5);
        String hostJson = mapper.writeValueAsString(host);
        HostResponseDto host2 = mapper.readValue(hostJson, HostResponseDto.class);
        assertEquals(host, host2);

        ProtectedAssetResponseDto asset = new ProtectedAssetResponseDto("ASSET-1", "00:11:22:33:44:55", "vlan-1", "CRITICAL_HOST", "Core DB");
        assertEquals(asset, mapper.readValue(mapper.writeValueAsString(asset), ProtectedAssetResponseDto.class));

        PolicyDecisionDto decision = new PolicyDecisionDto("POLICY_INFRA_TRUSTED", "MONITORED", "Trusted asset", "00:11:22:33:44:55/vlan-1");
        assertEquals(decision, mapper.readValue(mapper.writeValueAsString(decision), PolicyDecisionDto.class));

        PolicyDto policyDto = new PolicyDto("POLICY-1", 1, "MONITORED", "ALLOW_NORMAL", null, 0.0f, 100.0f, 1000L, "Test Policy");
        assertEquals(policyDto, mapper.readValue(mapper.writeValueAsString(policyDto), PolicyDto.class));

        HealthStatusDto status = HealthStatusDto.of("UP");
        assertEquals(status, mapper.readValue(mapper.writeValueAsString(status), HealthStatusDto.class));

        HealthDetailsDto details = new HealthDetailsDto("UP", "UP", "UP", "UP", "READY", "UP", "UP");
        assertEquals(details, mapper.readValue(mapper.writeValueAsString(details), HealthDetailsDto.class));

        ReloadResultDto reload = ReloadResultDto.of(true, "READY", "Reloaded 5 assets");
        assertEquals(reload, mapper.readValue(mapper.writeValueAsString(reload), ReloadResultDto.class));
    }

    @Test
    public void testDtoMapperEmptyCollections() {
        List<HostResponseDto> hosts = DtoMapper.toHostDtoList(Collections.emptyList());
        assertNotNull(hosts);
        assertTrue(hosts.isEmpty());

        List<ProtectedAssetResponseDto> assets = DtoMapper.toAssetDtoList(Collections.emptyList());
        assertNotNull(assets);
        assertTrue(assets.isEmpty());

        List<PolicyDto> policies = DtoMapper.toPolicyDtoList(Collections.emptyList());
        assertNotNull(policies);
        assertTrue(policies.isEmpty());
    }

    @Test
    public void testDtoMapperDomainObjects() {
        HostSecurityRecord record = new HostSecurityRecord("AA:BB:CC:DD:EE:FF", "192.168.1.10", 1000L);
        HostResponseDto hostDto = DtoMapper.toDto(record);
        assertNotNull(hostDto);
        assertEquals("AA:BB:CC:DD:EE:FF", hostDto.getMac());
        assertEquals("192.168.1.10", hostDto.getIp());
        assertEquals("None", hostDto.getVlan()); // VLAN always normalized to None

        ProtectedAsset asset = ProtectedAsset.builder()
                .assetId("GATEWAY-1")
                .macAddress("AA:BB:CC:DD:EE:FF")
                .vlanId("VLAN-100")
                .type(AssetType.GATEWAY_MAC)
                .description("Primary Gateway")
                .build();
        ProtectedAssetResponseDto assetDto = DtoMapper.toDto(asset);
        assertNotNull(assetDto);
        assertEquals("GATEWAY-1", assetDto.getAssetId());
        assertEquals("AA:BB:CC:DD:EE:FF", assetDto.getMacAddress());
        assertEquals("VLAN-100", assetDto.getVlanId());
        assertEquals("GATEWAY_MAC", assetDto.getAssetType());

        PolicyDecision decision = new PolicyDecision("AA:BB:CC:DD:EE:FF", "VLAN-100",
                "POLICY_INFRA_TRUSTED", SecurityState.MONITORED,
                ActionProfile.ALLOW_NORMAL, null, "Verified Gateway", false, 1000L);
        PolicyDecisionDto decisionDto = DtoMapper.toDto(decision);
        assertNotNull(decisionDto);
        assertEquals("POLICY_INFRA_TRUSTED", decisionDto.getTargetPolicyId());
        assertEquals("MONITORED", decisionDto.getTargetState());
        assertEquals("Verified Gateway", decisionDto.getReason());
        assertEquals("AA:BB:CC:DD:EE:FF/VLAN-100", decisionDto.getCorrelationId());

        Policy policy = new Policy("POLICY-1", 2, SecurityState.MONITORED, ActionProfile.ALLOW_NORMAL,
                null, 10.0f, 90.0f, 5000L, "Test Description");
        PolicyDto mappedPolicyDto = DtoMapper.toDto(policy);
        assertNotNull(mappedPolicyDto);
        assertEquals("POLICY-1", mappedPolicyDto.getPolicyId());
        assertEquals(2, mappedPolicyDto.getVersion());
        assertEquals("MONITORED", mappedPolicyDto.getTargetState());
        assertEquals("ALLOW_NORMAL", mappedPolicyDto.getActionProfile());
        assertEquals("Test Description", mappedPolicyDto.getDescription());
    }

    @Test
    public void testExceptionMapperStatusCodes() {
        // 400 Malformed / IllegalArgument / Configuration / Policy / Security exceptions
        Response resp400 = exceptionMapper.toResponse(new IllegalArgumentException("Invalid MAC address parameter"));
        assertEquals(400, resp400.getStatus());
        ErrorResponseDto err400 = (ErrorResponseDto) resp400.getEntity();
        assertEquals(400, err400.getStatus());

        Response respCfg = exceptionMapper.toResponse(new ConfigurationException("Malformed config"));
        assertEquals(400, respCfg.getStatus());

        Response respPolicy = exceptionMapper.toResponse(new PolicyException("Policy violation"));
        assertEquals(400, respPolicy.getStatus());

        Response respSec = exceptionMapper.toResponse(new SecurityException("Security violation"));
        assertEquals(400, respSec.getStatus());

        // 404 Missing lookup
        Response resp404 = exceptionMapper.toResponse(new WebApplicationException(Response.status(404).build()));
        assertEquals(404, resp404.getStatus());
        ErrorResponseDto err404 = (ErrorResponseDto) resp404.getEntity();
        assertEquals("Resource Not Found", err404.getError());

        // 405 Method Not Allowed
        Response resp405 = exceptionMapper.toResponse(new WebApplicationException(Response.status(405).build()));
        assertEquals(405, resp405.getStatus());
        ErrorResponseDto err405 = (ErrorResponseDto) resp405.getEntity();
        assertEquals("Method Not Allowed", err405.getError());

        // 415 Unsupported Media Type
        Response resp415 = exceptionMapper.toResponse(new WebApplicationException(Response.status(415).build()));
        assertEquals(415, resp415.getStatus());
        ErrorResponseDto err415 = (ErrorResponseDto) resp415.getEntity();
        assertEquals("Unsupported Media Type", err415.getError());

        // 500 Unhandled Error
        Response resp500 = exceptionMapper.toResponse(new RuntimeException("Unexpected runtime failure"));
        assertEquals(500, resp500.getStatus());
        ErrorResponseDto err500 = (ErrorResponseDto) resp500.getEntity();
        assertEquals(500, err500.getStatus());
    }

    @Test
    public void testRepeatedGetIdempotencyAndDuplicateReloads() {
        HostSecurityRecord record = new HostSecurityRecord("11:22:33:44:55:66", "10.1.1.1", 5000L);
        HostResponseDto dto1 = DtoMapper.toDto(record);
        HostResponseDto dto2 = DtoMapper.toDto(record);
        assertEquals(dto1, dto2); // Repeated mapping produces strictly equal DTOs (read idempotency)

        ReloadResultDto reload1 = ReloadResultDto.of(true, "READY", "Reloaded 3 assets");
        ReloadResultDto reload2 = ReloadResultDto.of(true, "READY", "Reloaded 3 assets");
        assertEquals(reload1.isSuccess(), reload2.isSuccess());
        assertEquals(reload1.getState(), reload2.getState());
        assertEquals(reload1.getMessage(), reload2.getMessage());
    }
}

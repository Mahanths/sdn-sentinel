package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.ReloadResult;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.ErrorResponseDto;
import org.sdnsentinel.security.rest.dto.PolicyDecisionDto;
import org.sdnsentinel.security.rest.dto.PolicyDto;
import org.sdnsentinel.security.rest.exception.SecurityExceptionMapper;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import org.sdnsentinel.security.service.EnforcementRepository;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;

import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.MultivaluedHashMap;
import javax.ws.rs.core.Response;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.annotation.Annotation;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Regression test verifying ONOS JAX-RS JSON serialization across every POJO, Collection, and error REST endpoint.
 */
public class RestJsonSerializationRegressionTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final JacksonJsonBodyWriter writer = new JacksonJsonBodyWriter();

    private JsonNode serializeEntity(Object entity) throws IOException {
        assertNotNull(entity);
        assertTrue(writer.isWriteable(entity.getClass(), entity.getClass(), new Annotation[0], MediaType.APPLICATION_JSON_TYPE),
                "Writer must accept " + entity.getClass().getName());

        AtomicBoolean closed = new AtomicBoolean(false);
        ByteArrayOutputStream baos = new ByteArrayOutputStream() {
            @Override
            public void close() throws IOException {
                closed.set(true);
                super.close();
            }
        };

        writer.writeTo(entity, entity.getClass(), entity.getClass(), new Annotation[0],
                MediaType.APPLICATION_JSON_TYPE, new MultivaluedHashMap<>(), baos);
        assertFalse(closed.get(), "MessageBodyWriter must flush without closing servlet output stream");

        String rawJson = new String(baos.toByteArray(), StandardCharsets.UTF_8);
        return mapper.readTree(rawJson);
    }

    @Test
    public void testApplicationRegistersJsonBodyWriterAndPreservesBuiltInTypes() {
        SecurityWebApplication app = new SecurityWebApplication();
        Set<Class<?>> classes = app.getClasses();
        assertTrue(classes.contains(JacksonJsonBodyWriter.class));
        assertTrue(classes.contains(SecurityExceptionMapper.class));

        assertFalse(writer.isWriteable(String.class, String.class, new Annotation[0], MediaType.APPLICATION_JSON_TYPE));
        assertFalse(writer.isWriteable(ObjectNode.class, ObjectNode.class, new Annotation[0], MediaType.APPLICATION_JSON_TYPE));
        assertFalse(writer.isWriteable(byte[].class, byte[].class, new Annotation[0], MediaType.APPLICATION_JSON_TYPE));
        assertFalse(writer.isWriteable(ByteArrayInputStream.class, ByteArrayInputStream.class, new Annotation[0], MediaType.APPLICATION_JSON_TYPE));
        assertFalse(writer.isWriteable(PolicyDto.class, PolicyDto.class, new Annotation[0], MediaType.TEXT_PLAIN_TYPE));
    }

    @Test
    public void testPreviouslyFailingRestResourcesSerializeCleanly() throws IOException {
        // 1. PolicyWebResource (/policies, /policies/evaluate/*)
        SecurityStoreService store = mock(SecurityStoreService.class);
        PolicyEngineService engine = mock(PolicyEngineService.class);
        Policy p = new Policy("POL-BLOCK", 1, SecurityState.BLOCKED, ActionProfile.HARD_BLOCK, null, 0f, 29f, 1000L, "Block tier");
        when(store.getAllPolicies()).thenReturn(Collections.singletonList(p));

        HostSecurityRecord host = new HostSecurityRecord(
                HostLocationContext.of(HostKey.of("00:11:22:33:44:55", "None"), "10.0.0.1", "of:0000000000000001", "1"));
        PolicyDecision decision = new PolicyDecision("00:11:22:33:44:55", "None", "POL-RATE", SecurityState.RATE_LIMITED,
                ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH, "Trust 75", true, 2000L);
        when(store.getHost(any())).thenReturn(host);
        when(engine.evaluate(host)).thenReturn(decision);

        PolicyWebResource policyResource = new PolicyWebResource() {
            @Override
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == SecurityStoreService.class) return serviceClass.cast(store);
                if (serviceClass == PolicyEngineService.class) return serviceClass.cast(engine);
                return null;
            }
        };

        Response policiesResp = policyResource.getPolicies();
        assertEquals(200, policiesResp.getStatus());
        JsonNode policiesJson = serializeEntity(policiesResp.getEntity());
        assertTrue(policiesJson.isArray());
        assertEquals("POL-BLOCK", policiesJson.get(0).get("policyId").asText());

        Response evalResp = policyResource.evaluatePolicy("00:11:22:33:44:55", "None");
        assertEquals(200, evalResp.getStatus());
        JsonNode evalJson = serializeEntity(evalResp.getEntity());
        assertEquals("POL-RATE", evalJson.get("targetPolicyId").asText());

        // 2. ProtectedAssetsWebResource (/assets, /assets/reload)
        ProtectedAssetsRegistryService assetsReg = mock(ProtectedAssetsRegistryService.class);
        ProtectedAsset gw = ProtectedAsset.builder()
                .assetId("GATEWAY-01").macAddress("6E:8C:20:2A:6F:11").vlanId("None")
                .type(AssetType.GATEWAY_MAC).description("Gateway").build();
        when(assetsReg.getAllAssets()).thenReturn(Collections.singleton(gw));
        when(assetsReg.reloadFromConfiguration()).thenReturn(ReloadResult.success(1, Collections.emptyList(), 5L));

        ProtectedAssetsWebResource assetsResource = new ProtectedAssetsWebResource() {
            @Override
            public <T> T get(Class<T> serviceClass) {
                return serviceClass == ProtectedAssetsRegistryService.class ? serviceClass.cast(assetsReg) : null;
            }
        };

        JsonNode assetsJson = serializeEntity(assetsResource.getAssets().getEntity());
        assertTrue(assetsJson.isArray());
        assertEquals("GATEWAY-01", assetsJson.get(0).get("assetId").asText());

        JsonNode reloadJson = serializeEntity(assetsResource.reloadAssets().getEntity());
        assertTrue(reloadJson.get("success").asBoolean());
        assertEquals("READY", reloadJson.get("state").asText());

        // 3. EnforcementDashboardWebResource (/dashboard/metrics, /dashboard/active, /status/{id}, /history/{host})
        EnforcementMetricsRegistry metricsReg = new EnforcementMetricsRegistry() {
            @Override public void incrementActive() {}
            @Override public void decrementActive() {}
            @Override public int getActiveTransactions() { return 2; }
            @Override public void recordSuccess(long t, long c, long i, long v) {}
            @Override public long getSuccessfulTransactions() { return 11L; }
            @Override public void recordFailure(long t) {}
            @Override public long getFailedTransactions() { return 0L; }
            @Override public void recordRollback(long t) {}
            @Override public long getRollbackCount() { return 0L; }
            @Override public void recordRetry() {}
            @Override public long getRetryCount() { return 0L; }
            @Override public void recordDuplicate() {}
            @Override public long getDuplicateCount() { return 0L; }
            @Override public void recordRequestReceived() {}
            @Override public long getReceivedRequests() { return 15L; }
            @Override public void recordValidationRejection() {}
            @Override public long getValidationRejections() { return 1L; }
            @Override public void setQueueDepthSupplier(IntSupplier s) {}
            @Override public int getQueueDepth() { return 0; }
            @Override public double getAverageCompileTimeMs() { return 1.0; }
            @Override public double getAverageInstallTimeMs() { return 2.0; }
            @Override public double getAverageVerifyTimeMs() { return 3.0; }
            @Override public double getAverageRollbackTimeMs() { return 0.0; }
            @Override public long getTotalExecutions() { return 11L; }
            @Override public void recordControllerRecovery(int c) {}
            @Override public long getControllerRecoveryCount() { return 0L; }
        };
        EnforcementTransactionRecord txRec = EnforcementTransactionRecord.initial(
                "TX-1", "COR-1", "00:11:22:33:44:55", "POL-1", ActionProfile.HARD_BLOCK, MeterProfile.LOW
        ).transitionTo(EnforcementState.VERIFIED, "Verified");
        EnforcementRepository txRepo = mock(EnforcementRepository.class);
        when(txRepo.getInFlightTransactions()).thenReturn(Collections.emptyList());
        when(txRepo.get("TX-1")).thenReturn(txRec);
        when(txRepo.getByMac("00:11:22:33:44:55")).thenReturn(Collections.singletonList(txRec));

        EnforcementDashboardWebResource dashResource = new EnforcementDashboardWebResource() {
            @Override
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == EnforcementMetricsRegistry.class) return serviceClass.cast(metricsReg);
                if (serviceClass == EnforcementRepository.class) return serviceClass.cast(txRepo);
                return null;
            }
        };

        JsonNode metricsJson = serializeEntity(dashResource.getMetrics().getEntity());
        assertEquals(2, metricsJson.get("activeTransactions").asInt());
        assertEquals(11L, metricsJson.get("successfulTransactions").asLong());

        JsonNode emptyActiveJson = serializeEntity(dashResource.getActiveTransactions().getEntity());
        assertTrue(emptyActiveJson.isArray());
        assertEquals(0, emptyActiveJson.size());

        JsonNode statusJson = serializeEntity(dashResource.getTransactionStatus("TX-1").getEntity());
        assertEquals("TX-1", statusJson.get("transactionId").asText());

        JsonNode historyJson = serializeEntity(dashResource.getTransactionHistory("00:11:22:33:44:55").getEntity());
        assertTrue(historyJson.isArray());
        assertEquals(1, historyJson.size());

        // 4. ErrorResponseDto (SecurityExceptionMapper + SecurityWebResource 404)
        SecurityExceptionMapper exMapper = new SecurityExceptionMapper();
        Response errResp = exMapper.toResponse(new IllegalArgumentException("Bad payload"));
        assertEquals(400, errResp.getStatus());
        JsonNode errJson = serializeEntity(errResp.getEntity());
        assertEquals(400, errJson.get("status").asInt());
        assertEquals("Bad payload", errJson.get("error").asText());

        SecurityWebResource secResource = new SecurityWebResource() {
            @Override
            public <T> T get(Class<T> serviceClass) {
                return serviceClass == SecurityStoreService.class ? serviceClass.cast(store) : null;
            }
        };
        when(store.getHost(any())).thenReturn(null);
        when(store.getHostByMac(any())).thenReturn(null);
        WebApplicationException notFound = assertThrows(WebApplicationException.class,
                () -> secResource.getHost("AA:BB:CC:DD:EE:FF", "None"));
        assertTrue(notFound.getResponse().getEntity() instanceof ErrorResponseDto);
        JsonNode notFoundJson = serializeEntity(notFound.getResponse().getEntity());
        assertEquals(404, notFoundJson.get("status").asInt());
        assertEquals("Host Not Found", notFoundJson.get("error").asText());
    }
}


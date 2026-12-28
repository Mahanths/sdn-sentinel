package org.sdnsentinel.security.rest;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.rest.dto.EnforcementDashboardDTO;
import org.sdnsentinel.security.rest.dto.EnforcementMetricsDto;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import org.sdnsentinel.security.service.EnforcementRepository;

import javax.ws.rs.core.Response;
import java.util.Collections;
import java.util.List;
import java.util.function.IntSupplier;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementDashboardWebResource} pure DTO decoupling and JSON response structure.
 */
public class EnforcementDashboardWebResourceTest {

    private EnforcementDashboardWebResource resource;

    private static class MockRepository implements EnforcementRepository {
        @Override public boolean save(EnforcementTransactionRecord record) { return true; }
        @Override public EnforcementTransactionRecord get(String executionId) {
            if ("TX-123".equals(executionId)) {
                return EnforcementTransactionRecord.initial(
                        executionId, "COR-123", "00:11:22:33:44:55", "POL-99",
                        ActionProfile.HARD_BLOCK, MeterProfile.LOW
                );
            }
            return null;
        }
        @Override public List<EnforcementTransactionRecord> getHistory(String executionId) { return Collections.emptyList(); }
        @Override public List<EnforcementTransactionRecord> getByMac(String mac) { return Collections.emptyList(); }
        @Override public List<EnforcementTransactionRecord> getInFlightTransactions() {
            return Collections.singletonList(get("TX-123"));
        }
        @Override public List<EnforcementTransactionRecord> getAll() { return Collections.emptyList(); }
        @Override public int cleanupOldRecords(long retentionDurationMs) { return 0; }
    }

    private static class MockMetrics implements EnforcementMetricsRegistry {
        @Override public void incrementActive() {}
        @Override public void decrementActive() {}
        @Override public int getActiveTransactions() { return 5; }
        @Override public void recordSuccess(long t, long c, long i, long v) {}
        @Override public long getSuccessfulTransactions() { return 100; }
        @Override public void recordFailure(long t) {}
        @Override public long getFailedTransactions() { return 2; }
        @Override public void recordRollback(long t) {}
        @Override public long getRollbackCount() { return 1; }
        @Override public void recordRetry() {}
        @Override public long getRetryCount() { return 0; }
        @Override public void recordDuplicate() {}
        @Override public long getDuplicateCount() { return 0; }
        @Override public void recordRequestReceived() {}
        @Override public long getReceivedRequests() { return 0; }
        @Override public void recordValidationRejection() {}
        @Override public long getValidationRejections() { return 0; }
        @Override public void setQueueDepthSupplier(IntSupplier s) {}
        @Override public int getQueueDepth() { return 0; }
        @Override public double getAverageCompileTimeMs() { return 2.5; }
        @Override public double getAverageInstallTimeMs() { return 10.0; }
        @Override public double getAverageVerifyTimeMs() { return 15.0; }
        @Override public double getAverageRollbackTimeMs() { return 0.0; }
        @Override public long getTotalExecutions() { return 102; }
        @Override public void recordControllerRecovery(int c) {}
        @Override public long getControllerRecoveryCount() { return 0; }
    }

    @Before
    public void setUp() {
        resource = new EnforcementDashboardWebResource() {
            @Override
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == EnforcementRepository.class) {
                    return serviceClass.cast(new MockRepository());
                } else if (serviceClass == EnforcementMetricsRegistry.class) {
                    return serviceClass.cast(new MockMetrics());
                }
                return null;
            }
        };
    }

    @Test
    public void testGetMetrics() {
        Response response = resource.getMetrics();
        assertEquals(200, response.getStatus());
        
        EnforcementMetricsDto dto = (EnforcementMetricsDto) response.getEntity();
        assertNotNull(dto);
        assertEquals(5, dto.getActiveTransactions());
        assertEquals(100, dto.getSuccessfulTransactions());
        assertEquals(2.5, dto.getAverageCompileTimeMs(), 0.01);
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testGetActiveTransactions() {
        Response response = resource.getActiveTransactions();
        assertEquals(200, response.getStatus());
        
        List<EnforcementDashboardDTO> active = (List<EnforcementDashboardDTO>) response.getEntity();
        assertNotNull(active);
        assertEquals(1, active.size());
        assertEquals("TX-123", active.get(0).getTransactionId());
    }

    @Test
    public void testGetTransactionStatusFound() {
        Response response = resource.getTransactionStatus("TX-123");
        assertEquals(200, response.getStatus());
        
        EnforcementDashboardDTO dto = (EnforcementDashboardDTO) response.getEntity();
        assertNotNull(dto);
        assertEquals("TX-123", dto.getTransactionId());
        assertEquals("00:11:22:33:44:55", dto.getHostMac());
    }

    @Test
    public void testGetTransactionStatusNotFound() {
        Response response = resource.getTransactionStatus("NON-EXISTENT");
        assertEquals(404, response.getStatus());
        
        String errorMsg = (String) response.getEntity();
        assertTrue(errorMsg.contains("not found"));
    }
}

package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import org.sdnsentinel.security.service.EnforcementRepository;

import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.util.List;

/**
 * REST resource for telemetry data (`/telemetry`).
 */
@Path("telemetry")
public class TelemetryWebResource extends AbstractWebResource {

    @GET
    @Path("stats")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getStats() {
        EnforcementMetricsRegistry registry = get(EnforcementMetricsRegistry.class);
        ObjectNode result = mapper().createObjectNode();
        
        if (registry != null) {
            result.put("activeTransactions", registry.getActiveTransactions());
            result.put("successfulTransactions", registry.getSuccessfulTransactions());
            result.put("failedTransactions", registry.getFailedTransactions());
            result.put("rollbackCount", registry.getRollbackCount());
            result.put("retryCount", registry.getRetryCount());
            result.put("queueDepth", registry.getQueueDepth());
            result.put("averageCompileTimeMs", registry.getAverageCompileTimeMs());
            result.put("averageInstallTimeMs", registry.getAverageInstallTimeMs());
            result.put("averageVerifyTimeMs", registry.getAverageVerifyTimeMs());
            result.put("averageRollbackTimeMs", registry.getAverageRollbackTimeMs());
            result.put("totalExecutions", registry.getTotalExecutions());
            result.put("receivedRequests", registry.getReceivedRequests());
            result.put("duplicateCommands", registry.getDuplicateCount());
            result.put("validationRejectedRequests", registry.getValidationRejections());
            result.put("controllerRecoveryCount", registry.getControllerRecoveryCount());
        }
        
        return Response.ok(result).build();
    }

    @GET
    @Path("latest")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getLatest() {
        EnforcementRepository repo = get(EnforcementRepository.class);
        List<EnforcementTransactionRecord> all = repo.getAll();
        
        if (all.isEmpty()) {
            ObjectNode result = mapper().createObjectNode();
            result.put("message", "No transactions found");
            return Response.status(Response.Status.NOT_FOUND).entity(result).build();
        }
        
        // Find latest record (assuming last in list or sort by timestamp)
        // Usually getAll() returns in append order, so last is newest
        EnforcementTransactionRecord latest = all.get(all.size() - 1);
        TransactionTimingMetrics metrics = latest.getFinalMetrics();
        
        ObjectNode result = mapper().createObjectNode();
        result.put("executionId", latest.getExecutionId());
        
        if (metrics != null) {
            result.put("totalTimeMs", metrics.getTotalMs());
            result.put("lockWaitMs", metrics.getLockWaitMs());
            result.put("policyEvaluationMs", metrics.getPolicyMs()); 
            result.put("flowBuildMs", metrics.getFlowBuildMs()); 
            result.put("flowSubmitMs", metrics.getFlowSubmitMs());
            result.put("verificationMs", metrics.getVerificationMs());
            result.put("cleanupMs", metrics.getCleanupMs());
            result.put("outcome", metrics.getOutcome() != null ? metrics.getOutcome().name() : "UNKNOWN");
        } else {
            result.put("message", "No metrics available for latest transaction");
        }
        
        return Response.ok(result).build();
    }
}

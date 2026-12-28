package org.sdnsentinel.security.rest;

import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.rest.dto.EnforcementDashboardDTO;
import org.sdnsentinel.security.rest.dto.EnforcementMetricsDto;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;
import org.sdnsentinel.security.service.EnforcementRepository;

import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.util.List;
import java.util.stream.Collectors;

/**
 * REST Web Resource providing real-time telemetry and read-only pre-populated dashboard DTOs.
 * Ensures zero REST layer calculation logic (`Rule 12`).
 */
@Path("dashboard")
public class EnforcementDashboardWebResource extends AbstractWebResource {

    /**
     * Retrieves the comprehensive metrics registry telemetry snapshot.
     */
    @GET
    @Path("metrics")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getMetrics() {
        EnforcementMetricsRegistry registry = get(EnforcementMetricsRegistry.class);
        return ok(new EnforcementMetricsDto(registry)).build();
    }

    /**
     * Retrieves all currently active (non-terminal) transactions in flight.
     */
    @GET
    @Path("active")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getActiveTransactions() {
        EnforcementRepository repo = get(EnforcementRepository.class);
        List<EnforcementDashboardDTO> active = repo.getInFlightTransactions().stream()
                .map(EnforcementDashboardDTO::fromRecord)
                .collect(Collectors.toList());
        return ok(active).build();
    }

    /**
     * Retrieves the real-time status of a specific execution ID.
     *
     * @param id execution transaction ID
     */
    @GET
    @Path("status/{id}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getTransactionStatus(@PathParam("id") String id) {
        EnforcementRepository repo = get(EnforcementRepository.class);
        EnforcementTransactionRecord record = repo.get(id);
        if (record == null) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity("{\"error\": \"Transaction not found\"}")
                    .build();
        }
        return ok(EnforcementDashboardDTO.fromRecord(record)).build();
    }

    /**
     * Retrieves the chronological transaction history for a specific endpoint MAC.
     *
     * @param host target MAC address
     */
    @GET
    @Path("history/{host}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getTransactionHistory(@PathParam("host") String host) {
        EnforcementRepository repo = get(EnforcementRepository.class);
        List<EnforcementDashboardDTO> history = repo.getByMac(host).stream()
                .map(EnforcementDashboardDTO::fromRecord)
                .collect(Collectors.toList());
        return ok(history).build();
    }
}

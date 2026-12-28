package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.event.TelemetryPredictionEvent;
import org.sdnsentinel.security.validation.FlowCorrelationKey;
import org.sdnsentinel.security.validation.ShadowValidatorService;

import javax.ws.rs.Consumes;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.io.InputStream;

@Path("validation")
public class ValidationWebResource extends AbstractWebResource {

    @GET
    @Path("report")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getValidationReport() {
        ShadowValidatorService validatorService = get(ShadowValidatorService.class);
        if (validatorService == null) {
            return Response.status(Response.Status.SERVICE_UNAVAILABLE)
                    .entity("{\"error\":\"ShadowValidatorService not found\"}").build();
        }

        // Read-only report retrieval (P2.4: no unauthenticated disk-write side effects on GET)
        String jsonReport = validatorService.generateValidationReportJson();
        return Response.ok(jsonReport).build();
    }

    @POST
    @Path("telemetry-event")
    @Consumes(MediaType.APPLICATION_JSON)
    public Response submitTelemetryEvent(InputStream stream) {
        ShadowValidatorService validatorService = get(ShadowValidatorService.class);
        if (validatorService == null) {
            return Response.status(Response.Status.SERVICE_UNAVAILABLE).build();
        }

        try {
            ObjectMapper mapper = new ObjectMapper();
            JsonNode root = mapper.readTree(stream);

            String flowId = root.path("flowId").asText();
            String[] parts = flowId.split("-");
            if (parts.length < 3) {
                return Response.status(Response.Status.BAD_REQUEST).entity("Invalid flowId format").build();
            }

            String[] srcParts = parts[0].split(":");
            String[] dstParts = parts[1].split(":");
            int protocol = Integer.parseInt(parts[2]);

            FlowCorrelationKey key = new FlowCorrelationKey(
                    srcParts[0], dstParts[0],
                    Integer.parseInt(srcParts[1]), Integer.parseInt(dstParts[1]),
                    protocol, System.currentTimeMillis()
            );

            TelemetryPredictionEvent event = new TelemetryPredictionEvent(
                    key,
                    new double[40], // Mock features since we only care about parity matching for predictions
                    root.path("predictedClass").asInt(),
                    root.path("confidence").asDouble(),
                    root.path("anomalyScore").asDouble(),
                    root.path("modelVersion").asText("unknown"),
                    root.path("featureSchema").asText("unknown"),
                    root.path("predictionSchema").asText("binary"),
                    100.0f,
                    0.0f,
                    0.0f,
                    100.0f,
                    "POLICY_DEFAULT_MONITORED",
                    0L
            );

            validatorService.submitTelemetryEvent(event);
            return Response.ok().build();

        } catch (Exception e) {
            System.err.println("Error parsing telemetry event: " + e.getMessage());
            return Response.serverError().build();
        }
    }
}

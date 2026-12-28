package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.TrustManagerService;
import org.sdnsentinel.security.validation.PredictionValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.ws.rs.Consumes;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.io.InputStream;
import java.util.List;

/**
 * REST endpoint for ingesting ML predictions from the external Telemetry Service.
 * Enforces HTTP 409 Conflict replays, fail-closed 503 backpressure/clock outages,
 * and unmodified PredictionRecord DTO output on GET /history.
 */
@Path("prediction")
public class PredictionWebResource extends AbstractWebResource {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @POST
    @Path("ingest")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response ingestPrediction(InputStream stream) {
        PredictionRequestDto prediction;
        try {
            prediction = mapper().readValue(stream, PredictionRequestDto.class);
        } catch (Exception e) {
            return jsonError(Response.Status.BAD_REQUEST, "Invalid prediction payload format");
        }

        if (prediction == null || prediction.getMac() == null) {
            return jsonError(Response.Status.BAD_REQUEST, "Invalid prediction payload or missing MAC");
        }

        try {
            log.debug("Received ML prediction for host {}: class {}, confidence {}",
                    prediction.getMac(), prediction.getPredictedClass(), prediction.getConfidence());

            PredictionRecord record = new PredictionRecord(prediction);
            PredictionValidator validator = get(PredictionValidator.class);
            PredictionHistoryRepository repo = get(PredictionHistoryRepository.class);
            TrustManagerService trustManager = get(TrustManagerService.class);

            if (validator != null && !validator.validate(record)) {
                return mapNonSuccessResponse(record.getStatus(), record.getRejectionReason(), record.getFinalTrust());
            }

            if (!prediction.isFinal()) {
                if (repo != null) {
                    if (trustManager != null) {
                        TrustManagerService.HostResolutionResult resolved = trustManager.resolveHostIdentity(
                                prediction.getMac(), prediction.getVlanId());
                        if (resolved.getStatus() == TrustManagerService.HostResolutionStatus.RESOLVED
                                && resolved.getHostKey() != null) {
                            repo.saveForHost(resolved.getHostKey(), record);
                        }
                    } else {
                        repo.save(record);
                    }
                }
                ObjectNode okNode = mapper().createObjectNode();
                okNode.put("status", "success");
                okNode.put("message", "Intermediate prediction logged");
                return Response.ok(okNode).build();
            }

            if (trustManager == null) {
                return jsonServiceUnavailable("TrustManagerService not available", false, null);
            }
            if (repo == null || !repo.isDistributedReady()) {
                return jsonServiceUnavailable("Distributed PredictionHistoryRepository unavailable", false, null);
            }

            HostSecurityRecord updatedRecord = trustManager.evaluatePrediction(record, true);
            PredictionStatus finalStatus = record.getStatus();

            if (updatedRecord == null) {
                return mapNonSuccessResponse(finalStatus, record.getRejectionReason(), record.getFinalTrust());
            }

            ObjectNode okNode = mapper().createObjectNode();
            okNode.put("status", "success");
            okNode.put("newTrust", updatedRecord.getTrustScore());
            return Response.ok(okNode).build();

        } catch (PredictionHistoryRepository.ClaimCapacityExhaustedException capEx) {
            return jsonServiceUnavailable(capEx.getMessage(), true, "120");
        } catch (PredictionHistoryRepository.ClockUnavailableException
                 | PredictionHistoryRepository.MarkerIntegrityException
                 | PredictionHistoryRepository.DistributedStorageUnavailableException unavailableEx) {
            return jsonServiceUnavailable(unavailableEx.getMessage(), false, null);
        } catch (Exception e) {
            log.error("Error processing prediction", e);
            return jsonError(Response.Status.INTERNAL_SERVER_ERROR, e.getMessage());
        }
    }

    private Response mapNonSuccessResponse(PredictionStatus status, String reason, float finalTrust) {
        if (status == PredictionStatus.CONFLICT_APPLIED || status == PredictionStatus.DUPLICATE) {
            return jsonConflict("APPLIED", reason, finalTrust);
        }
        if (status == PredictionStatus.CONFLICT_IN_PROGRESS || status == PredictionStatus.IN_PROGRESS) {
            return jsonConflict("IN_PROGRESS", reason, null);
        }
        if (status == PredictionStatus.CONFLICT_REJECTED) {
            return jsonConflict("REJECTED", reason, null);
        }
        if (status == PredictionStatus.CONFLICT_SEQUENCE) {
            return jsonConflict("SEQUENCE_COLLISION", reason, null);
        }
        if (status == PredictionStatus.TIMED_OUT) {
            return jsonError(Response.Status.GATEWAY_TIMEOUT, reason);
        }
        if (status == PredictionStatus.REJECTED) {
            return jsonError(Response.Status.BAD_REQUEST, reason);
        }
        if (status == PredictionStatus.SERVICE_UNAVAILABLE) {
            boolean cap = reason != null && reason.contains("CAPACITY_EXHAUSTED");
            boolean markerBp = reason != null && (reason.contains("HIGH_VOLUME_MARKER_BACKPRESSURE")
                    || reason.contains("RECONCILIATION_BACKLOG"));
            return jsonServiceUnavailable(reason, cap, cap ? "120" : (markerBp ? "60" : null));
        }
        if (status == PredictionStatus.FAILED && reason != null
                && (reason.contains("not found") || reason.contains("vanished"))) {
            return jsonError(Response.Status.NOT_FOUND, reason);
        }
        if (status == PredictionStatus.FAILED) {
            return jsonServiceUnavailable(reason, false, null);
        }
        return jsonError(Response.Status.NOT_FOUND, reason);
    }

    private Response jsonError(Response.Status status, String message) {
        ObjectNode err = mapper().createObjectNode();
        err.put("error", message != null ? message : "Unknown error");
        return Response.status(status).entity(err).build();
    }

    private Response jsonConflict(String conflictType, String message, Float finalTrust) {
        ObjectNode body = mapper().createObjectNode();
        body.put("status", "conflict");
        body.put("conflictType", conflictType);
        body.put("error", message != null ? message : "Conflict: " + conflictType);
        if ("APPLIED".equals(conflictType) && finalTrust != null) {
            body.put("finalTrust", finalTrust);
        }
        return Response.status(Response.Status.CONFLICT).entity(body).build();
    }

    private Response jsonServiceUnavailable(String message, boolean capacityExhausted, String retryAfterSec) {
        ObjectNode body = mapper().createObjectNode();
        body.put("error", message != null ? message : "Service unavailable");
        if (capacityExhausted) {
            body.put("capacityExhausted", true);
        }
        Response.ResponseBuilder builder = Response.status(Response.Status.SERVICE_UNAVAILABLE).entity(body);
        if (retryAfterSec != null) {
            builder.header("Retry-After", retryAfterSec);
        }
        return builder.build();
    }

    @GET
    @Path("history")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getPredictionHistory() {
        PredictionHistoryRepository repo = get(PredictionHistoryRepository.class);
        if (repo == null) {
            return Response.status(Response.Status.SERVICE_UNAVAILABLE)
                    .entity("{\"error\":\"PredictionHistoryRepository not available\"}").build();
        }
        try {
            List<PredictionRecord> records = repo.getAll();
            ArrayNode arrayNode = mapper().createArrayNode();
            for (PredictionRecord r : records) {
                arrayNode.add(mapper().valueToTree(r));
            }
            ObjectNode root = mapper().createObjectNode();
            root.set("history", arrayNode);
            return Response.ok(root).build();
        } catch (PredictionHistoryRepository.DistributedStorageUnavailableException ex) {
            return jsonServiceUnavailable(ex.getMessage(), false, null);
        }
    }
}

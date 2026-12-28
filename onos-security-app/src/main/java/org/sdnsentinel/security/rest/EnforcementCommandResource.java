package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.rest.dto.CancelCommandRequestDto;
import org.sdnsentinel.security.rest.dto.DemoCommandRequestDto;
import org.sdnsentinel.security.rest.dto.ManualCommandRequestDto;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.command.CancelTransactionCommand;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.service.command.RunDemoScenarioCommand;
import org.sdnsentinel.security.rest.filter.AuthenticationFilter;
import org.sdnsentinel.security.telemetry.TimingRecorder;
import org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics;
import org.sdnsentinel.security.validation.AuthorizationResult;
import org.sdnsentinel.security.validation.AuthorizationValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.ws.rs.Consumes;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.Produces;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import java.io.IOException;
import java.io.InputStream;

/**
 * Transactional enforcement command REST endpoints (`Sub-Slice 6.5`).
 * Strict architectural isolation (`Rule 7` & `Invariant 9`): delegates entirely to {@link AuthorizationValidator}
 * and {@link EnforcementCommandBus} without any direct references to {@code EnforcementTransactionCoordinator} or storage layer.
 */
@Path("command")
public class EnforcementCommandResource extends AbstractWebResource {

    private static final Logger log = LoggerFactory.getLogger(EnforcementCommandResource.class);

    @Context
    protected ContainerRequestContext requestContext;

    @Context
    protected SecurityContext securityContext;

    protected AuthenticationFilter.VerifiedIdentity resolveServerVerifiedIdentity() {
        if (requestContext != null) {
            Object verified = requestContext.getProperty(AuthenticationFilter.ATTR_AUTH_VERIFIED);
            Object op = requestContext.getProperty(AuthenticationFilter.ATTR_VERIFIED_OPERATOR);
            Object role = requestContext.getProperty(AuthenticationFilter.ATTR_VERIFIED_ROLE);
            if (Boolean.TRUE.equals(verified) && op instanceof String && role instanceof OperatorRole) {
                return new AuthenticationFilter.VerifiedIdentity((String) op, (OperatorRole) role);
            }
            AuthenticationFilter.VerifiedIdentity fromReq = AuthenticationFilter.authenticateRequest(requestContext);
            if (fromReq != null) {
                return fromReq;
            }
        }
        return AuthenticationFilter.resolveFromContainerSecurityContext(securityContext);
    }

    private Response unauthorized(String code, String message) {
        return Response.status(Response.Status.UNAUTHORIZED)
                .type(MediaType.APPLICATION_JSON)
                .entity("{\"errorCode\":\"" + code + "\",\"message\":\"" + message + "\"}")
                .build();
    }

    /**
     * Submits a manual enforcement command (`POST /command/manual`).
     */
    @POST
    @Path("manual")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response submitManualCommand(InputStream stream) {
        try {
            org.sdnsentinel.security.service.EnforcementMetricsRegistry metrics = get(org.sdnsentinel.security.service.EnforcementMetricsRegistry.class);
            if (metrics != null) metrics.recordRequestReceived();
        } catch (Exception e) {
            log.trace("Failed to record request received metric", e);
        }

        TransactionTimingMetrics.Builder telemetryBuilder = TransactionTimingMetrics.builder();
        TimingRecorder.TelemetryCarrier telemetryCarrier = () -> telemetryBuilder;
        TimingRecorder.markRestReceived(telemetryCarrier);

        try {
            AuthenticationFilter.VerifiedIdentity verified = resolveServerVerifiedIdentity();
            if (verified == null) {
                return unauthorized("ERR_AUTH_001", "Server authentication required");
            }

            ManualCommandRequestDto dto = mapper().readValue(stream, ManualCommandRequestDto.class);
            if (dto == null) {
                return badRequest("Request payload cannot be null");
            }

            OperatorRole role = verified.getRole();
            if (dto.getOperatorRole() != null && !dto.getOperatorRole().trim().isEmpty()) {
                OperatorRole claimedRole = AuthenticationFilter.parseExactRole(dto.getOperatorRole());
                if (claimedRole == null || claimedRole != role) {
                    return forbidden("ERR_AUTH_002",
                            "Client-supplied operatorRole does not match server-verified role (" + role + ")");
                }
            }

            String operator = verified.getOperator();
            if (dto.getOperator() != null && !dto.getOperator().trim().isEmpty()
                    && !dto.getOperator().trim().equals(operator)
                    && role != OperatorRole.SYSTEM) {
                return forbidden("ERR_AUTH_002",
                        "Operator mismatch: authenticated as " + operator);
            }
            if (role == OperatorRole.SYSTEM && dto.getOperator() != null && !dto.getOperator().trim().isEmpty()) {
                operator = dto.getOperator().trim();
            }

            ActionProfile profile = parseProfile(dto.getActionProfile(), ActionProfile.RATE_LIMIT_MEDIUM);
            MeterProfile meter = parseMeter(dto.getMeterProfile(), MeterProfile.MEDIUM);

            AuthorizationResult ticketAuth = AuthorizationValidator.authorizeTicket(operator, dto.getTicket(), role);
            if (!ticketAuth.isAuthorized()) {
                return forbidden(ticketAuth.getErrorCode(), ticketAuth.getMessage());
            }

            AuthorizationResult profileAuth = AuthorizationValidator.authorizeActionProfile(operator, role, profile);
            if (!profileAuth.isAuthorized()) {
                return forbidden(profileAuth.getErrorCode(), profileAuth.getMessage());
            }

            TimingRecorder.markDtoValidated(telemetryCarrier);

            String cmdId = dto.getCommandId() != null ? dto.getCommandId() : "CMD-" + System.currentTimeMillis();
            String idempKey = dto.getIdempotencyKey() != null ? dto.getIdempotencyKey() : "IDEMP-" + cmdId;
            String reason = dto.getReason() != null ? dto.getReason() : "Manual REST request";

            Integer customRate = dto.getRateKbps();
            if (customRate != null) {
                if (customRate <= 0) {
                    return badRequest("rateKbps must be greater than 0");
                }
                if (customRate > org.sdnsentinel.security.SecurityConstants.RATE_MAX_KBPS) {
                    return badRequest("rateKbps cannot exceed maximum allowed rate of " + org.sdnsentinel.security.SecurityConstants.RATE_MAX_KBPS);
                }
            }

            ManualEnforcementCommand command = new ManualEnforcementCommand(
                    cmdId, idempKey, operator, dto.getTicket(), reason,
                    null, null, dto.getHostMac(), dto.getPolicyId(), profile, meter,
                    dto.getTrustScore(), customRate, dto.getManualOverride()
            );

            EnforcementCommandBus bus = get(EnforcementCommandBus.class);
            String resolvedChecksum = (dto.getCommandChecksum() != null && !dto.getCommandChecksum().trim().isEmpty())
                    ? dto.getCommandChecksum().trim()
                    : org.sdnsentinel.security.validation.CommandValidator.computeChecksum(command);
            CommandContext ctx = CommandContext.of(operator, dto.getTicket(), role, "REST", resolvedChecksum);
            ctx = ctx.withTelemetry(telemetryBuilder);
            
            TimingRecorder.markCommandCreated(ctx);
            CommandDispatchResult result = bus.dispatchWithContext(command, ctx);

            return formatResultResponse(result, bus);
        } catch (IOException e) {
            log.error("[EnforcementCommandResource] Failed to parse ManualCommandRequestDto", e);
            return badRequest("Invalid JSON structure: " + e.getMessage());
        }
    }

    /**
     * Submits a transaction cancellation request (`POST /command/cancel/{id}`).
     */
    @POST
    @Path("cancel/{id}")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response cancelCommand(@PathParam("id") String id, InputStream stream) {
        try {
            CancelCommandRequestDto dto = null;
            if (stream != null) {
                try {
                    dto = mapper().readValue(stream, CancelCommandRequestDto.class);
                } catch (Exception ignored) {
                    // Allow empty or null body when canceling via path param ID
                }
            }
            if (dto == null) {
                dto = new CancelCommandRequestDto();
            }

            String targetId = id != null && !id.trim().isEmpty() ? id.trim() : dto.getTargetExecutionId();
            if (targetId == null || targetId.isEmpty()) {
                return badRequest("Target execution ID cannot be empty");
            }

            AuthenticationFilter.VerifiedIdentity verified = resolveServerVerifiedIdentity();
            if (verified == null) {
                return unauthorized("ERR_AUTH_001", "Server authentication required");
            }

            OperatorRole role = verified.getRole();
            if (dto.getOperatorRole() != null && !dto.getOperatorRole().trim().isEmpty()) {
                OperatorRole claimedRole = AuthenticationFilter.parseExactRole(dto.getOperatorRole());
                if (claimedRole == null || claimedRole != role) {
                    return forbidden("ERR_AUTH_002", "Client-supplied operatorRole does not match server-verified role");
                }
            }
            if (!role.hasMinimumPrivilege(OperatorRole.SECURITY_ADMIN)) {
                AuthorizationResult roleAuth = AuthorizationResult.insufficientRole(verified.getOperator(), role, "CANCEL_TRANSACTION");
                return forbidden(roleAuth.getErrorCode(), roleAuth.getMessage());
            }

            String operator = verified.getOperator();
            if (dto.getOperator() != null && !dto.getOperator().trim().isEmpty()
                    && !dto.getOperator().trim().equals(operator)
                    && role != OperatorRole.SYSTEM) {
                return forbidden("ERR_AUTH_002", "Operator mismatch: authenticated as " + operator);
            }
            if (role == OperatorRole.SYSTEM && dto.getOperator() != null && !dto.getOperator().trim().isEmpty()) {
                operator = dto.getOperator().trim();
            }
            AuthorizationResult ticketAuth = AuthorizationValidator.authorizeTicket(operator, dto.getTicket(), role);
            if (!ticketAuth.isAuthorized()) {
                return forbidden(ticketAuth.getErrorCode(), ticketAuth.getMessage());
            }

            String cmdId = dto.getCommandId() != null ? dto.getCommandId() : "CMD-CAN-" + System.currentTimeMillis();
            String idempKey = dto.getIdempotencyKey() != null ? dto.getIdempotencyKey() : "IDEMP-CAN-" + cmdId;
            String reason = dto.getReason() != null ? dto.getReason() : "Operator requested cancellation";

            CancelTransactionCommand command = new CancelTransactionCommand(
                    cmdId, idempKey, operator, dto.getTicket(), reason,
                    null, null, targetId
            );

            EnforcementCommandBus bus = get(EnforcementCommandBus.class);
            CommandDispatchResult result = bus.dispatch(command);
            return formatResultResponse(result);
        } catch (Exception e) {
            log.error("[EnforcementCommandResource] Error processing cancel command", e);
            return badRequest("Failed to process cancellation request: " + e.getMessage());
        }
    }

    /**
     * Retrieves the execution status of a dispatched enforcement transaction.
     */
    @GET
    @Path("status/{id}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getCommandStatus(@PathParam("id") String id) {
        EnforcementCommandBus bus = get(EnforcementCommandBus.class);
        org.sdnsentinel.security.model.EnforcementContext ctx = bus.getContext(id);
        if (ctx == null) {
            return Response.status(Response.Status.NOT_FOUND)
                .entity("{\"error\":\"Execution ID not found\"}")
                .build();
        }

        ObjectNode node = mapper().createObjectNode();
        node.put("executionId", ctx.getExecutionId());
        node.put("commandId", ctx.getCorrelationId());
        node.put("state", ctx.getState() != null ? ctx.getState().name() : "UNKNOWN");
        node.put("decision", ctx.getDecision() != null ? ctx.getDecision().getTargetState().name() : "UNKNOWN");
        node.put("targetState", ctx.getDecision() != null && ctx.getDecision().getTargetState() != null ? ctx.getDecision().getTargetState().name() : "UNKNOWN");
        node.put("policyId", ctx.getDecision() != null && ctx.getDecision().getPolicyId() != null ? ctx.getDecision().getPolicyId() : "NONE");
        if (ctx.getDecision() != null && ctx.getDecision().getCustomRateKbps() != null) {
            node.put("rateKbps", ctx.getDecision().getCustomRateKbps());
        }
        node.put("isVerified", ctx.getState() == org.sdnsentinel.security.model.EnforcementState.VERIFIED);
        node.put("isFailed", ctx.getState() == org.sdnsentinel.security.model.EnforcementState.FAILED || ctx.getState() == org.sdnsentinel.security.model.EnforcementState.ROLLED_BACK);
        
        return Response.ok(node).build();
    }

    /**
     * Triggers a deterministic demonstration scenario (`POST /command/demo/{id}`).
     */
    @POST
    @Path("demo/{id}")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response runDemoCommand(@PathParam("id") String id, InputStream stream) {
        try {
            DemoCommandRequestDto dto = null;
            if (stream != null) {
                try {
                    dto = mapper().readValue(stream, DemoCommandRequestDto.class);
                } catch (Exception ignored) {
                    // Allow empty body when triggering demo via path param ID
                }
            }
            if (dto == null) {
                dto = new DemoCommandRequestDto();
            }

            String scenario = id != null && !id.trim().isEmpty() ? id.trim() : dto.getScenarioName();
            if (scenario == null || scenario.isEmpty()) {
                return badRequest("Scenario name cannot be empty");
            }

            AuthenticationFilter.VerifiedIdentity verified = resolveServerVerifiedIdentity();
            if (verified == null) {
                return unauthorized("ERR_AUTH_001", "Server authentication required");
            }

            OperatorRole role = verified.getRole();
            if (dto.getOperatorRole() != null && !dto.getOperatorRole().trim().isEmpty()) {
                OperatorRole claimedRole = AuthenticationFilter.parseExactRole(dto.getOperatorRole());
                if (claimedRole == null || claimedRole != role) {
                    return forbidden("ERR_AUTH_002", "Client-supplied operatorRole does not match server-verified role");
                }
            }

            String operator = verified.getOperator();
            if (dto.getOperator() != null && !dto.getOperator().trim().isEmpty()
                    && !dto.getOperator().trim().equals(operator)
                    && role != OperatorRole.SYSTEM) {
                return forbidden("ERR_AUTH_002", "Operator mismatch: authenticated as " + operator);
            }
            if (role == OperatorRole.SYSTEM && dto.getOperator() != null && !dto.getOperator().trim().isEmpty()) {
                operator = dto.getOperator().trim();
            }
            AuthorizationResult ticketAuth = AuthorizationValidator.authorizeTicket(operator, dto.getTicket(), role);
            if (!ticketAuth.isAuthorized()) {
                return forbidden(ticketAuth.getErrorCode(), ticketAuth.getMessage());
            }

            if (!role.hasMinimumPrivilege(OperatorRole.SECURITY_ADMIN)) {
                AuthorizationResult roleAuth = AuthorizationResult.insufficientRole(operator, role, "RUN_DEMO_SCENARIO");
                return forbidden(roleAuth.getErrorCode(), roleAuth.getMessage());
            }

            String cmdId = dto.getCommandId() != null ? dto.getCommandId() : "CMD-DEMO-" + System.currentTimeMillis();
            String idempKey = dto.getIdempotencyKey() != null ? dto.getIdempotencyKey() : "IDEMP-DEMO-" + cmdId;

            RunDemoScenarioCommand command = new RunDemoScenarioCommand(
                    cmdId, idempKey, operator, dto.getTicket(), "Demo scenario execution: " + scenario,
                    null, null, scenario
            );

            EnforcementCommandBus bus = get(EnforcementCommandBus.class);
            CommandDispatchResult result = bus.dispatch(command);
            return formatResultResponse(result);
        } catch (Exception e) {
            log.error("[EnforcementCommandResource] Error processing demo command", e);
            return badRequest("Failed to trigger demo scenario: " + e.getMessage());
        }
    }

    private Response formatResultResponse(CommandDispatchResult result) {
        return formatResultResponse(result, null);
    }

    private Response formatResultResponse(CommandDispatchResult result, EnforcementCommandBus bus) {
        ObjectNode node = mapper().createObjectNode();
        node.put("commandId", result.getCommandId());
        node.put("idempotencyKey", result.getIdempotencyKey());
        node.put("executionId", result.getExecutionId());
        node.put("status", result.getStatus() != null ? result.getStatus().name() : "UNKNOWN");
        node.put("message", result.getMessage());
        if (bus != null && result.getExecutionId() != null) {
            org.sdnsentinel.security.model.EnforcementContext execCtx = bus.getContext(result.getExecutionId());
            if (execCtx != null && execCtx.getDecision() != null) {
                org.sdnsentinel.security.model.PolicyDecision d = execCtx.getDecision();
                if (d.getPolicyId() != null) node.put("resolvedPolicyId", d.getPolicyId());
                if (d.getTargetState() != null) node.put("resolvedState", d.getTargetState().name());
                if (d.getCustomRateKbps() != null) node.put("resolvedRateKbps", d.getCustomRateKbps());
                if (d.getTargetTrustScore() != null) node.put("resolvedTrustScore", d.getTargetTrustScore());
            }
        }

        if (!result.isAccepted()) {
            try {
                org.sdnsentinel.security.service.EnforcementMetricsRegistry metrics = get(org.sdnsentinel.security.service.EnforcementMetricsRegistry.class);
                if (metrics != null) metrics.recordValidationRejection();
            } catch (Exception e) {
                log.trace("Failed to record validation rejection metric", e);
            }
            if (result.getMessage() != null && (result.getMessage().contains("ERR_CMD_003") || result.getMessage().contains("checksum mismatch"))) {
                return Response.status(409).entity(node).build();
            }
            if (result.getMessage() != null && result.getMessage().contains("ERR_PROTECTED_ASSET")) {
                return forbidden("ERR_PROTECTED_ASSET", result.getMessage());
            }
            return Response.status(Response.Status.BAD_REQUEST).entity(node).build();
        }
        if (result.getStatus() == CommandStatus.DUPLICATE) {
            try {
                org.sdnsentinel.security.service.EnforcementMetricsRegistry metrics = get(org.sdnsentinel.security.service.EnforcementMetricsRegistry.class);
                if (metrics != null) metrics.recordDuplicate();
            } catch (Exception e) {
                log.trace("Failed to record duplicate metric", e);
            }
            return Response.status(Response.Status.OK).entity(node).build();
        }
        return Response.status(Response.Status.ACCEPTED).entity(node).build();
    }

    private Response badRequest(String message) {
        try {
            org.sdnsentinel.security.service.EnforcementMetricsRegistry metrics = get(org.sdnsentinel.security.service.EnforcementMetricsRegistry.class);
            if (metrics != null) metrics.recordValidationRejection();
        } catch (Exception e) {
            log.trace("Failed to record validation rejection metric", e);
        }
        ObjectNode node = mapper().createObjectNode();
        node.put("error", "BAD_REQUEST");
        node.put("message", message);
        return Response.status(Response.Status.BAD_REQUEST).entity(node).build();
    }

    private Response forbidden(String code, String message) {
        try {
            org.sdnsentinel.security.service.EnforcementMetricsRegistry metrics = get(org.sdnsentinel.security.service.EnforcementMetricsRegistry.class);
            if (metrics != null) metrics.recordValidationRejection();
        } catch (Exception e) {
            log.trace("Failed to record validation rejection metric", e);
        }
        ObjectNode node = mapper().createObjectNode();
        node.put("errorCode", code);
        node.put("message", message);
        return Response.status(Response.Status.FORBIDDEN).entity(node).build();
    }

    private ActionProfile parseProfile(String profileStr, ActionProfile fallback) {
        if (profileStr == null || profileStr.trim().isEmpty()) {
            return fallback;
        }
        try {
            return ActionProfile.valueOf(profileStr.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    private MeterProfile parseMeter(String meterStr, MeterProfile fallback) {
        if (meterStr == null || meterStr.trim().isEmpty() || "NONE".equalsIgnoreCase(meterStr.trim())) {
            return null;
        }
        try {
            return MeterProfile.valueOf(meterStr.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }
}

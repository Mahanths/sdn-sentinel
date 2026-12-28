package org.sdnsentinel.security.rest;

import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.rest.dto.ErrorResponseDto;
import org.sdnsentinel.security.rest.dto.HostResponseDto;
import org.sdnsentinel.security.rest.mapper.DtoMapper;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;

import javax.ws.rs.DELETE;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.Produces;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.util.List;

/**
 * REST resource controller for endpoint security records and platform health (`/onos/v1/security`).
 * Thin adapter layer: strictly delegates all lookups and diagnostics to underlying OSGi services.
 */
@Path("")
public class SecurityWebResource extends AbstractWebResource {

    @GET
    @Path("hosts")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getHosts() {
        SecurityStoreService storeService = get(SecurityStoreService.class);
        List<HostSecurityRecord> records = storeService.getAllHosts();
        List<HostResponseDto> dtoList = DtoMapper.toHostDtoList(records);
        com.fasterxml.jackson.databind.node.ObjectNode root = mapper().createObjectNode();
        root.set("hosts", mapper().valueToTree(dtoList));
        return Response.ok(root).build();
    }

    @GET
    @Path("hosts/{mac}/{vlan}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getHost(@PathParam("mac") String mac, @PathParam("vlan") String vlan) {
        SecurityStoreService storeService = get(SecurityStoreService.class);
        HostSecurityRecord record = storeService.getHost(HostKey.of(mac, vlan));
        if (record == null && ("None".equalsIgnoreCase(vlan) || "vlan-1".equalsIgnoreCase(vlan))) {
            record = storeService.getHostByMac(mac);
        }
        if (record == null) {
            throw new WebApplicationException(Response.status(Response.Status.NOT_FOUND)
                    .entity(ErrorResponseDto.of(404, "Host Not Found", "/onos/v1/security/hosts/" + mac + "/" + vlan))
                    .type(MediaType.APPLICATION_JSON)
                    .build());
        }
        com.fasterxml.jackson.databind.node.ObjectNode root = mapper().valueToTree(DtoMapper.toDto(record));
        return Response.ok(root).build();
    }

    @DELETE
    @Path("hosts/{mac}/{vlan}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response deleteHost(@PathParam("mac") String mac, @PathParam("vlan") String vlan) {
        if (mac == null || mac.trim().isEmpty()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(ErrorResponseDto.of(400, "Invalid MAC address", "/onos/sdnsentinel/hosts"))
                    .type(MediaType.APPLICATION_JSON)
                    .build();
        }
        String normVlan = (vlan == null || vlan.trim().isEmpty()) ? "None" : vlan.trim();
        ProtectedAssetsRegistryService reg = get(ProtectedAssetsRegistryService.class);
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(mac, null)
                || (reg != null && reg.isProtected(mac, normVlan))) {
            return Response.status(Response.Status.FORBIDDEN)
                    .entity(ErrorResponseDto.of(403, "ERR_PROTECTED_ASSET: Protected infrastructure cannot be purged",
                            "/onos/sdnsentinel/hosts/" + mac + "/" + normVlan))
                    .type(MediaType.APPLICATION_JSON)
                    .build();
        }
        SecurityStoreService storeService = get(SecurityStoreService.class);
        HostKey key = HostKey.of(mac, normVlan);
        HostSecurityRecord record = storeService.getHost(key);
        if (record == null && ("None".equalsIgnoreCase(normVlan) || "vlan-1".equalsIgnoreCase(normVlan))) {
            record = storeService.getHostByMac(mac);
            if (record != null) {
                key = HostKey.of(record.getMac(), normVlan);
            }
        }
        if (record == null) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(ErrorResponseDto.of(404, "Host Not Found", "/onos/sdnsentinel/hosts/" + mac + "/" + normVlan))
                    .type(MediaType.APPLICATION_JSON)
                    .build();
        }
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(record.getMac(), record.getIp())
                || (reg != null && reg.isProtectedIp(record.getIp()))) {
            return Response.status(Response.Status.FORBIDDEN)
                    .entity(ErrorResponseDto.of(403, "ERR_PROTECTED_ASSET: Protected infrastructure cannot be purged",
                            "/onos/sdnsentinel/hosts/" + mac + "/" + normVlan))
                    .type(MediaType.APPLICATION_JSON)
                    .build();
        }
        int flowsRemoved = 0;
        int metersRemoved = 0;
        try {
            org.sdnsentinel.security.service.FlowManagerService flowMgr = get(org.sdnsentinel.security.service.FlowManagerService.class);
            if (flowMgr != null) {
                flowsRemoved = flowMgr.removeAllFlows(record.getMac(), record.getSwitchId());
            }
        } catch (Exception ignored) {
            // Best-effort flow cleanup prior to removing record
        }
        try {
            org.sdnsentinel.security.service.MeterManagerService meterMgr = get(org.sdnsentinel.security.service.MeterManagerService.class);
            if (meterMgr != null) {
                metersRemoved = meterMgr.removeAllMeters(record.getMac());
            }
        } catch (Exception ignored) {
            // Best-effort meter cleanup prior to removing record
        }
        HostSecurityRecord removed = storeService.removeHost(key);
        boolean stillPresent = storeService.getHost(key) != null;
        if (removed == null || stillPresent) {
            return Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                    .entity(ErrorResponseDto.of(500, "Failed to remove host from SecurityStore",
                            "/onos/sdnsentinel/hosts/" + mac + "/" + normVlan))
                    .type(MediaType.APPLICATION_JSON)
                    .build();
        }
        com.fasterxml.jackson.databind.node.ObjectNode root = mapper().createObjectNode();
        root.put("success", true);
        root.put("mac", record.getMac());
        root.put("vlan", key.getVlanId());
        root.put("flowsRemoved", flowsRemoved);
        root.put("metersRemoved", metersRemoved);
        return Response.ok(root).build();
    }

    @GET
    @Path("health")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getHealth() {
        com.fasterxml.jackson.databind.node.ObjectNode result = mapper().createObjectNode();
        try {
            SecurityStoreService storeService = get(SecurityStoreService.class);
            PolicyEngineService policyService = get(PolicyEngineService.class);
            if (storeService != null && policyService != null) {
                result.put("status", "UP");
                return Response.ok(result).build();
            }
        } catch (Exception e) {
            // Service lookup failed
        }
        result.put("status", "DOWN");
        return Response.status(Response.Status.SERVICE_UNAVAILABLE)
                .entity(result)
                .build();
    }

    @GET
    @Path("health/details")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getHealthDetails() {
        String overall = "UP";
        String storage = "UP";
        String cluster = "UP";
        String serializer = "UP";
        String registry = "READY";
        String policyEngine = "UP";
        String eventBus = "UP";

        try {
            SecurityStoreService storeService = get(SecurityStoreService.class);
            if (storeService == null) {
                storage = "DOWN";
                overall = "DEGRADED";
            } else if (storeService instanceof org.sdnsentinel.security.service.HealthService) {
                org.sdnsentinel.security.service.HealthService health =
                        (org.sdnsentinel.security.service.HealthService) storeService;
                if (!health.isStorageHealthy()) {
                    storage = "DOWN";
                    overall = "DEGRADED";
                }
                if (!health.isSerializerReady()) {
                    serializer = "DEGRADED";
                    overall = "DEGRADED";
                }
                if (!health.isClusterReady()) {
                    cluster = "DOWN";
                    overall = "DEGRADED";
                }
            }
        } catch (Exception e) {
            storage = "DOWN";
            overall = "DEGRADED";
        }

        try {
            org.onosproject.cluster.ClusterService clusterService = get(org.onosproject.cluster.ClusterService.class);
            if (clusterService != null && (clusterService.getLocalNode() == null
                    || clusterService.getNodes() == null || clusterService.getNodes().isEmpty())) {
                cluster = "DOWN";
                overall = "DEGRADED";
            }
        } catch (Exception e) {
            cluster = "ERROR";
            overall = "DEGRADED";
        }

        try {
            ProtectedAssetsRegistryService registryService = get(ProtectedAssetsRegistryService.class);
            if (registryService != null && registryService.getRegistryState() != null) {
                registry = registryService.getRegistryState().name();
                if (!"READY".equals(registry)) {
                    overall = "DEGRADED";
                }
            } else {
                registry = "DOWN";
                overall = "DEGRADED";
            }
        } catch (Exception e) {
            registry = "DOWN";
            overall = "DEGRADED";
        }

        try {
            PolicyEngineService policyService = get(PolicyEngineService.class);
            if (policyService == null) {
                policyEngine = "DOWN";
                overall = "DEGRADED";
            }
        } catch (Exception e) {
            policyEngine = "DOWN";
            overall = "DEGRADED";
        }

        String meterSubsystem = "UP";
        int pendingAddMeters = 0;
        int pendingRemovalMeters = 0;
        int hydrationFailures = 0;
        String hydrationError = null;
        String meterReason = null;
        boolean meterDirty = false;
        boolean rollbackIncompleteCooldownOpen = false;
        Integer availableDevices = null;
        Integer totalDevices = null;

        try {
            org.onosproject.net.device.DeviceService deviceService = get(org.onosproject.net.device.DeviceService.class);
            if (deviceService != null) {
                availableDevices = deviceService.getAvailableDeviceCount();
                totalDevices = deviceService.getDeviceCount();
                if (availableDevices == 0) {
                    overall = "DEGRADED";
                }
            }
        } catch (Exception e) {
            overall = "DEGRADED";
        }

        try {
            org.sdnsentinel.security.service.EnforcementCommandBus cmdBus = get(org.sdnsentinel.security.service.EnforcementCommandBus.class);
            if (cmdBus == null) {
                eventBus = "DOWN";
                overall = "DEGRADED";
            } else {
                hydrationFailures = cmdBus.getHydrationDecodeFailureCount();
                hydrationError = cmdBus.getHydrationError();
                if (hydrationFailures > 0) {
                    serializer = "DEGRADED";
                    overall = "DEGRADED";
                }
                if (!cmdBus.isHydrated()) {
                    eventBus = "DEGRADED";
                    storage = "DEGRADED";
                    overall = "DEGRADED";
                }
                if (cmdBus.isMeterDirtyBreakerOpen()) {
                    meterDirty = true;
                    meterSubsystem = "DIRTY";
                    overall = "DEGRADED";
                }
                rollbackIncompleteCooldownOpen = cmdBus.isRollbackIncompleteCooldownOpen();
                if (rollbackIncompleteCooldownOpen) {
                    overall = "DEGRADED";
                }
            }
        } catch (Exception e) {
            eventBus = "ERROR";
            hydrationError = "HEALTH_QUERY_ERROR:" + e.getClass().getSimpleName() + ":" + e.getMessage();
            overall = "DEGRADED";
        }

        try {
            org.sdnsentinel.security.service.MeterManagerService meterMgr = get(org.sdnsentinel.security.service.MeterManagerService.class);
            if (meterMgr == null) {
                if (!meterDirty) {
                    meterSubsystem = "DOWN";
                }
                overall = "DEGRADED";
            } else {
                pendingAddMeters = meterMgr.getPendingAddMeterCount();
                pendingRemovalMeters = meterMgr.getPendingRemovalMeterCount();
                if (meterMgr.isMeterTableDirty()) {
                    meterDirty = true;
                    meterSubsystem = "DIRTY";
                    meterReason = meterMgr.getMeterHealthReason();
                    overall = "DEGRADED";
                } else if (!meterDirty && (pendingRemovalMeters > 0 || pendingAddMeters > 0)) {
                    meterSubsystem = pendingRemovalMeters > 0 ? "PENDING_REMOVAL" : "PENDING_ADD";
                    if ("UP".equals(overall)) {
                        overall = "DEGRADED";
                    }
                }
            }
        } catch (Exception e) {
            if (!meterDirty) {
                meterSubsystem = "ERROR";
            }
            meterReason = "HEALTH_QUERY_ERROR:" + e.getClass().getSimpleName() + ":" + e.getMessage();
            overall = "DEGRADED";
        }

        com.fasterxml.jackson.databind.node.ObjectNode result = mapper().createObjectNode();
        result.put("overall", overall);
        result.put("storage", storage);
        result.put("cluster", cluster);
        result.put("serializer", serializer);
        result.put("registry", registry);
        result.put("policyEngine", policyEngine);
        result.put("eventBus", eventBus);
        result.put("meterSubsystem", meterSubsystem);
        result.put("pendingAddMeters", pendingAddMeters);
        result.put("pendingRemovalMeters", pendingRemovalMeters);
        result.put("hydrationDecodeFailures", hydrationFailures);
        result.put("rollbackIncompleteCooldownOpen", rollbackIncompleteCooldownOpen);
        if (availableDevices != null) {
            result.put("availableDevices", availableDevices);
        }
        if (totalDevices != null) {
            result.put("totalDevices", totalDevices);
        }
        if (hydrationError != null) {
            result.put("hydrationError", hydrationError);
        }
        if (meterReason != null) {
            result.put("meterHealthReason", meterReason);
        }
        
        if ("DOWN".equals(overall)) {
            return Response.status(Response.Status.SERVICE_UNAVAILABLE).entity(result).build();
        }
        return Response.ok(result).build();
    }
}

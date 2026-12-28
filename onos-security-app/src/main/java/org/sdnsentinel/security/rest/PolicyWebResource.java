package org.sdnsentinel.security.rest;

import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.rest.dto.ErrorResponseDto;
import org.sdnsentinel.security.rest.dto.PolicyDecisionDto;
import org.sdnsentinel.security.rest.dto.PolicyDto;
import org.sdnsentinel.security.rest.mapper.DtoMapper;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.SecurityStoreService;

import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.Produces;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.util.List;

/**
 * REST resource controller for security policy management (`/onos/v1/security/policies`).
 * Thin adapter layer: queries stored policies and requests pure policy evaluation from PolicyEngineService.
 */
@Path("policies")
public class PolicyWebResource extends AbstractWebResource {

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response getPolicies() {
        SecurityStoreService storeService = get(SecurityStoreService.class);
        List<Policy> policies = storeService.getAllPolicies();
        List<PolicyDto> dtoList = DtoMapper.toPolicyDtoList(policies);
        return Response.ok(dtoList).build();
    }

    @POST
    @Path("evaluate/{mac}/{vlan}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response evaluatePolicy(@PathParam("mac") String mac, @PathParam("vlan") String vlan) {
        SecurityStoreService storeService = get(SecurityStoreService.class);
        PolicyEngineService policyEngineService = get(PolicyEngineService.class);

        HostSecurityRecord record = storeService.getHost(HostKey.of(mac, vlan));
        if (record == null && ("None".equalsIgnoreCase(vlan) || "vlan-1".equalsIgnoreCase(vlan))) {
            record = storeService.getHostByMac(mac);
        }
        if (record == null) {
            throw new WebApplicationException(Response.status(Response.Status.NOT_FOUND)
                    .entity(ErrorResponseDto.of(404, "Host Not Found", "/onos/v1/security/policies/evaluate/" + mac + "/" + vlan))
                    .type(MediaType.APPLICATION_JSON)
                    .build());
        }

        PolicyDecision decision = policyEngineService.evaluate(record);
        PolicyDecisionDto dto = DtoMapper.toDto(decision);
        return Response.ok(dto).build();
    }
}

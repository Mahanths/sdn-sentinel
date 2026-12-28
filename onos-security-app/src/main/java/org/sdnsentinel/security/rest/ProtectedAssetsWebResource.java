package org.sdnsentinel.security.rest;

import org.onosproject.rest.AbstractWebResource;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.ReloadResult;
import org.sdnsentinel.security.rest.dto.ProtectedAssetResponseDto;
import org.sdnsentinel.security.rest.dto.ReloadResultDto;
import org.sdnsentinel.security.rest.mapper.DtoMapper;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;

import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import java.util.List;
import java.util.Set;

/**
 * REST resource controller for protected critical infrastructure assets (`/onos/v1/security/assets`).
 * Thin adapter layer: delegates queries and configuration reloads to ProtectedAssetsRegistryService.
 */
@Path("assets")
public class ProtectedAssetsWebResource extends AbstractWebResource {

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response getAssets() {
        ProtectedAssetsRegistryService registryService = get(ProtectedAssetsRegistryService.class);
        Set<ProtectedAsset> assets = registryService.getAllAssets();
        List<ProtectedAssetResponseDto> dtoList = DtoMapper.toAssetDtoList(assets);
        return Response.ok(dtoList).build();
    }

    @POST
    @Path("reload")
    @Produces(MediaType.APPLICATION_JSON)
    public Response reloadAssets() {
        ProtectedAssetsRegistryService registryService = get(ProtectedAssetsRegistryService.class);
        ReloadResult result = registryService.reloadFromConfiguration();
        String message;
        if (result.getWarnings() != null && !result.getWarnings().isEmpty()) {
            message = String.join("; ", result.getWarnings());
        } else if (result.isSuccess()) {
            message = "Reloaded " + result.getLoadedAssets() + " assets";
        } else {
            message = "Reload failed";
        }
        ReloadResultDto dto = new ReloadResultDto(
                result.isSuccess(),
                result.getState() != null ? result.getState().name() : "FAILED",
                message,
                System.currentTimeMillis()
        );
        return Response.ok(dto).build();
    }
}

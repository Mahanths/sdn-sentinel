package org.sdnsentinel.security.rest.exception;

import org.sdnsentinel.security.exception.ConfigurationException;
import org.sdnsentinel.security.exception.PolicyException;
import org.sdnsentinel.security.exception.SecurityException;
import org.sdnsentinel.security.rest.dto.ErrorResponseDto;

import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.UriInfo;
import javax.ws.rs.ext.ExceptionMapper;
import javax.ws.rs.ext.Provider;

/**
 * Global JAX-RS exception mapper for SDN Sentinel REST endpoints (`/onos/v1/security/*`).
 * Ensures all unhandled exceptions, validation errors, and domain violations return standard
 * JSON payloads (`ErrorResponseDto`) with appropriate HTTP status codes.
 */
@Provider
public class SecurityExceptionMapper implements ExceptionMapper<Throwable> {

    @Context
    private UriInfo uriInfo;

    @Override
    public Response toResponse(Throwable exception) {
        String path = uriInfo != null ? uriInfo.getPath() : "/onos/v1/security/*";
        int status = 500;
        String message = exception.getMessage() != null ? exception.getMessage() : "Internal Server Error";

        if (exception instanceof WebApplicationException) {
            status = ((WebApplicationException) exception).getResponse().getStatus();
            if (status == 404 && (message == null || message.equals("HTTP 404 Not Found"))) {
                message = "Resource Not Found";
            } else if (status == 405) {
                message = "Method Not Allowed";
            } else if (status == 415) {
                message = "Unsupported Media Type";
            }
        } else if (exception instanceof IllegalArgumentException || exception instanceof ConfigurationException) {
            status = 400;
        } else if (exception instanceof PolicyException) {
            status = 400;
        } else if (exception instanceof SecurityException) {
            status = 400;
        }

        ErrorResponseDto errorDto = ErrorResponseDto.of(status, message, path);
        return Response.status(status)
                .entity(errorDto)
                .type(MediaType.APPLICATION_JSON)
                .build();
    }
}

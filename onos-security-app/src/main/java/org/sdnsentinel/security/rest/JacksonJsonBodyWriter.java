package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.ws.rs.Produces;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.MultivaluedMap;
import javax.ws.rs.core.StreamingOutput;
import javax.ws.rs.ext.MessageBodyWriter;
import javax.ws.rs.ext.Provider;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.lang.annotation.Annotation;
import java.lang.reflect.Type;

/**
 * JAX-RS JSON {@link MessageBodyWriter} for DTOs, collections, and error payloads returned by SDN Sentinel REST resources.
 * <p>
 * ONOS's {@code AbstractWebApplication} only registers {@code JsonBodyWriter} for {@link ObjectNode}; returning POJOs or
 * {@code List<DTO>} without this provider fails at runtime with HTTP 500 ({@code MessageBodyWriter not found}).
 */
@Provider
@Produces(MediaType.APPLICATION_JSON)
public class JacksonJsonBodyWriter implements MessageBodyWriter<Object> {

    private final ObjectMapper objectMapper;

    public JacksonJsonBodyWriter() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.configure(JsonGenerator.Feature.AUTO_CLOSE_TARGET, false);
        this.objectMapper = mapper;
    }

    @Override
    public boolean isWriteable(Class<?> type, Type genericType, Annotation[] annotations, MediaType mediaType) {
        if (type == null) {
            return false;
        }
        // Leave ONOS ObjectNode to org.onlab.rest.JsonBodyWriter and raw strings/streams to Jersey defaults.
        if (ObjectNode.class.isAssignableFrom(type)
                || CharSequence.class.isAssignableFrom(type)
                || byte[].class.equals(type)
                || InputStream.class.isAssignableFrom(type)
                || Reader.class.isAssignableFrom(type)
                || File.class.isAssignableFrom(type)
                || StreamingOutput.class.isAssignableFrom(type)) {
            return false;
        }
        if (mediaType != null
                && !MediaType.APPLICATION_JSON_TYPE.isCompatible(mediaType)
                && !mediaType.getSubtype().toLowerCase().endsWith("+json")) {
            return false;
        }
        return objectMapper.canSerialize(type);
    }

    @Override
    public long getSize(Object t, Class<?> type, Type genericType, Annotation[] annotations, MediaType mediaType) {
        return -1L;
    }

    @Override
    public void writeTo(
            Object t,
            Class<?> type,
            Type genericType,
            Annotation[] annotations,
            MediaType mediaType,
            MultivaluedMap<String, Object> httpHeaders,
            OutputStream entityStream) throws IOException, WebApplicationException {
        objectMapper.writeValue(entityStream, t);
        entityStream.flush();
    }
}


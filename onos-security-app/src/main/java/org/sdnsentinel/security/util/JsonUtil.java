package org.sdnsentinel.security.util;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.sdnsentinel.security.exception.SecurityException;

import java.io.IOException;

/**
 * Utility class providing safe Jackson JSON serialization and deserialization
 * for REST request/response payloads, event maps, and audit entries.
 */
public final class JsonUtil {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .configure(SerializationFeature.FAIL_ON_EMPTY_BEANS, false);

    private JsonUtil() {
        // Prevent instantiation
    }

    /**
     * Serializes any Java object into a formatted JSON string.
     *
     * @param obj object to serialize
     * @return JSON representation string
     */
    public static String toJson(Object obj) {
        if (obj == null) return "{}";
        try {
            return MAPPER.writeValueAsString(obj);
        } catch (JsonProcessingException e) {
            throw new SecurityException("Failed to serialize object to JSON: " + obj.getClass().getSimpleName(), e);
        }
    }

    /**
     * Deserializes a JSON string into a Java object of the specified class.
     *
     * @param json JSON string
     * @param clazz target class
     * @param <T> generic return type
     * @return deserialized instance
     */
    public static <T> T fromJson(String json, Class<T> clazz) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            return MAPPER.readValue(json, clazz);
        } catch (IOException e) {
            throw new SecurityException("Failed to deserialize JSON to class: " + clazz.getSimpleName(), e);
        }
    }

    /**
     * Gets the shared, thread-safe ObjectMapper instance.
     *
     * @return ObjectMapper instance
     */
    public static ObjectMapper getMapper() {
        return MAPPER;
    }
}

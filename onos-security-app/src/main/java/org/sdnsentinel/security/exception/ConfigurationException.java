package org.sdnsentinel.security.exception;

/**
 * Thrown when runtime component properties, trust thresholds, or rate configurations
 * are malformed or violate system constraints.
 */
public class ConfigurationException extends SecurityException {
    private static final long serialVersionUID = 1L;

    public ConfigurationException(String message) {
        super(message);
    }

    public ConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}

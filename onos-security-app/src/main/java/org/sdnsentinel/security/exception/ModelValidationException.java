package org.sdnsentinel.security.exception;

/**
 * Exception thrown when a machine learning model fails to pass validation checks
 * during loading (e.g. invalid checksum, version mismatch, or incorrect feature shape).
 */
public class ModelValidationException extends RuntimeException {
    
    public ModelValidationException(String message) {
        super(message);
    }
    
    public ModelValidationException(String message, Throwable cause) {
        super(message, cause);
    }
}

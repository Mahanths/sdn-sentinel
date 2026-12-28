package org.sdnsentinel.security.exception;

/**
 * Root exception class for all SDN Sentinel Security Platform errors and operational violations.
 */
public class SecurityException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public SecurityException(String message) {
        super(message);
    }

    public SecurityException(String message, Throwable cause) {
        super(message, cause);
    }
}

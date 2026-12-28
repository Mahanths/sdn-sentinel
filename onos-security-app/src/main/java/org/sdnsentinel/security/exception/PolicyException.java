package org.sdnsentinel.security.exception;

/**
 * Thrown when a security policy cannot be evaluated, is malformed, or causes an unresolvable conflict.
 */
public class PolicyException extends SecurityException {
    private static final long serialVersionUID = 1L;

    public PolicyException(String message) {
        super(message);
    }

    public PolicyException(String message, Throwable cause) {
        super(message, cause);
    }
}

package org.sdnsentinel.security.exception;

/**
 * Thrown when the RollbackEngine encounters a failure while executing the LIFO undo stack
 * to restore data plane state following a verification error.
 */
public class RollbackException extends SecurityException {
    private static final long serialVersionUID = 1L;

    public RollbackException(String message) {
        super(message);
    }

    public RollbackException(String message, Throwable cause) {
        super(message, cause);
    }
}

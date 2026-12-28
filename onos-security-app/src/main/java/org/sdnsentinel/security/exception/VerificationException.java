package org.sdnsentinel.security.exception;

/**
 * Thrown when the VerificationEngine detects that an enforcement action (such as flow installation
 * or meter creation) failed to reflect properly in the datapath after retries.
 */
public class VerificationException extends SecurityException {
    private static final long serialVersionUID = 1L;

    public VerificationException(String message) {
        super(message);
    }

    public VerificationException(String message, Throwable cause) {
        super(message, cause);
    }
}

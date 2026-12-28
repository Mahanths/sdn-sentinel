package org.sdnsentinel.security.service;

/**
 * Common domain contract for all hardware verifiers (`Refinement 2`).
 * Ensures every verifier (`FlowVerifier`, `MeterVerifier`, `DeviceVerifier`, `PolicyVerifier`,
 * `ConsistencyVerifier`, `DriftVerifier`) consumes {@link VerificationContext} and produces
 * {@link VerificationEvidence}.
 */
public interface Verifier {

    /**
     * Returns the unique identifier/name of this verifier (e.g., "FlowVerifier").
     */
    String getName();

    /**
     * Interrogates the data plane or domain context to verify enforcement state.
     *
     * @param context Immutable verification context containing policy parameters and hardware targets.
     * @return Structured verification evidence containing confidence score and diagnostics.
     */
    VerificationEvidence verify(VerificationContext context);
}

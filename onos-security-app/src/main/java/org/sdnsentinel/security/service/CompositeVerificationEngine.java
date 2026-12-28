package org.sdnsentinel.security.service;

/**
 * Domain interface for the Composite Verification Engine (`Refinement 4` & `Refinement 8`).
 * Decouples individual verifiers (`DeviceVerifier`, `FlowVerifier`, `MeterVerifier`, etc.) from the
 * transaction coordination layer, orchestrating sequential execution and short-circuit evaluation.
 */
public interface CompositeVerificationEngine {

    /**
     * Executes the sequential verification pipeline against the provided domain context.
     *
     * @param context Immutable verification context containing policy requirements and hardware targets.
     * @return Hierarchical composite verification result aggregating all verifier evidence.
     */
    VerificationResult verify(VerificationContext context);
}

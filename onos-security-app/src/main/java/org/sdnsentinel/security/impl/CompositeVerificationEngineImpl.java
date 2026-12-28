package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.service.CompositeVerificationEngine;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.VerificationEvidence;
import org.sdnsentinel.security.service.VerificationResult;
import org.sdnsentinel.security.service.verifier.ConsistencyVerifier;
import org.sdnsentinel.security.service.verifier.DeviceVerifier;
import org.sdnsentinel.security.service.verifier.DriftVerifier;
import org.sdnsentinel.security.service.verifier.FlowVerifier;
import org.sdnsentinel.security.service.verifier.MeterVerifier;
import org.sdnsentinel.security.service.verifier.PolicyVerifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Implementation of {@link CompositeVerificationEngine} (`Refinement 4`).
 * Orchestrates sequential execution of all verifiers (`Device -> Flow -> Meter -> Policy -> Consistency -> Drift`) (`Refinement 8`)
 * and enforces short-circuit evaluation upon hard failures like `UNREACHABLE` (`Refinement 7`).
 */
@Component(immediate = true, service = CompositeVerificationEngine.class)
public class CompositeVerificationEngineImpl implements CompositeVerificationEngine {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected DataplaneAdapter dataplaneAdapter;

    @Activate
    protected void activate() {
        log.info("Activating CompositeVerificationEngineImpl (Sequential Hardware Verification Pipeline)...");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating CompositeVerificationEngineImpl...");
    }

    @Override
    public VerificationResult verify(VerificationContext context) {
        long start = System.currentTimeMillis();
        if (context == null) {
            return VerificationResult.hardFailure(org.sdnsentinel.security.service.VerificationConfidence.UNKNOWN,
                    "CompositeVerificationEngine", "Context cannot be null", 0);
        }

        // 1. Device reachability verification (Refinement 8 step 1)
        DeviceVerifier deviceVerifier = new DeviceVerifier(dataplaneAdapter);
        VerificationEvidence devEv = deviceVerifier.verify(context);
        if (devEv.isHardFailure()) {
            log.warn("Short-circuiting verification pipeline due to hard failure in DeviceVerifier: {}", devEv.getReason());
            return VerificationResult.composite(devEv, null, null, null, null, null, System.currentTimeMillis() - start);
        }

        // 2. Flow rules verification (Refinement 8 step 2)
        FlowVerifier flowVerifier = new FlowVerifier(dataplaneAdapter);
        VerificationEvidence flowEv = flowVerifier.verify(context);
        if (flowEv.isHardFailure()) {
            log.warn("Short-circuiting verification pipeline due to hard failure in FlowVerifier: {}", flowEv.getReason());
            return VerificationResult.composite(devEv, flowEv, null, null, null, null, System.currentTimeMillis() - start);
        }

        // 3. Meter bands verification (Refinement 8 step 3)
        MeterVerifier meterVerifier = new MeterVerifier(dataplaneAdapter);
        VerificationEvidence meterEv = meterVerifier.verify(context);
        if (meterEv.isHardFailure()) {
            log.warn("Short-circuiting verification pipeline due to hard failure in MeterVerifier: {}", meterEv.getReason());
            return VerificationResult.composite(devEv, flowEv, meterEv, null, null, null, System.currentTimeMillis() - start);
        }

        // 4. Policy correspondence verification (Refinement 8 step 4)
        PolicyVerifier policyVerifier = new PolicyVerifier();
        VerificationEvidence polEv = policyVerifier.verify(context);
        if (polEv.isHardFailure()) {
            log.warn("Short-circuiting verification pipeline due to hard failure in PolicyVerifier: {}", polEv.getReason());
            return VerificationResult.composite(devEv, flowEv, meterEv, polEv, null, null, System.currentTimeMillis() - start);
        }

        // 5. Table consistency verification (Refinement 8 step 5)
        ConsistencyVerifier consistencyVerifier = new ConsistencyVerifier(dataplaneAdapter);
        VerificationEvidence consEv = consistencyVerifier.verify(context);
        if (consEv.isHardFailure()) {
            log.warn("Short-circuiting verification pipeline due to hard failure in ConsistencyVerifier: {}", consEv.getReason());
            return VerificationResult.composite(devEv, flowEv, meterEv, polEv, consEv, null, System.currentTimeMillis() - start);
        }

        // 6. Drift & residual rule verification (Refinement 8 step 6)
        DriftVerifier driftVerifier = new DriftVerifier(dataplaneAdapter);
        VerificationEvidence driftEv = driftVerifier.verify(context);

        long totalDuration = System.currentTimeMillis() - start;
        return VerificationResult.composite(devEv, flowEv, meterEv, polEv, consEv, driftEv, totalDuration);
    }

    public void setDataplaneAdapter(DataplaneAdapter dataplaneAdapter) {
        this.dataplaneAdapter = dataplaneAdapter;
    }
}

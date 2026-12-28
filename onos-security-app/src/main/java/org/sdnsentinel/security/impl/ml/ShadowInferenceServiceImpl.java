package org.sdnsentinel.security.impl.ml;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.ml.MLInferenceService;
import org.sdnsentinel.security.service.ml.ShadowInferenceService;
import org.sdnsentinel.security.model.HostSecurityRecord;

/**
 * Executes ML inferences in Shadow Mode.
 * This service explicitly does NOT affect the Trust Score or Enforcement mechanisms.
 * It is solely for logging and validation against the existing rule engine.
 */
@Component(immediate = true, service = ShadowInferenceService.class)
public class ShadowInferenceServiceImpl implements ShadowInferenceService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MLInferenceService mlInferenceService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile ProtectedAssetsRegistryService protectedAssetsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile SecurityStoreService securityStoreService;
    
    // Configurable threshold for shadow validation
    private double confidenceThreshold = 0.80;

    @Activate
    protected void activate() {
        log.info("Started ShadowInferenceServiceImpl in OBSERVE ONLY mode.");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Stopped ShadowInferenceServiceImpl");
    }

    @Override
    public void processShadowInference(MLContext context) {
        if (context == null) {
            return;
        }
        String rawHost = context.getHostId() != null ? context.getHostId().toString().trim() : "";
        String hostMac = rawHost.contains("/") ? rawHost.split("/")[0].trim() : rawHost;
        String hostIp = null;
        if (securityStoreService != null && !hostMac.isEmpty()) {
            HostSecurityRecord rec = securityStoreService.getHostByMac(hostMac);
            if (rec != null) {
                hostIp = rec.getIp();
            }
        }
        boolean exempt = "10.10.10.1".equals(hostIp)
                || (protectedAssetsRegistry != null && (!hostMac.isEmpty() && protectedAssetsRegistry.isProtected(hostMac, "None")
                || (hostIp != null && protectedAssetsRegistry.isProtectedIp(hostIp))));
        if (exempt) {
            log.debug("[SHADOW-EXEMPT] Protected infrastructure host {} (ip={}) skipped from shadow trigger telemetry", hostMac, hostIp);
            return;
        }
        long start = System.nanoTime();
        
        // 1. Run the inference pipeline
        PredictionResult result = mlInferenceService.predict(context);
        
        // 2. Extract results
        int attackClass = result.getPredictedClass();
        double confidence = result.getConfidence();
        boolean wouldTrigger = confidence >= confidenceThreshold && attackClass > 0;
        long pipelineLatency = System.nanoTime() - start;
        
        // 3. Map classification integer to human readable for telemetry
        String className = mapClassToString(attackClass);
        
        // 4. Log telemetry (No Enforcement!)
        log.info("--- SHADOW INFERENCE ---");
        log.info("Host: {}", context.getHostId());
        log.info("Device: {}", context.getDeviceId());
        log.info("Decision Function: {}", result.getAnomalyScore());
        log.info("Attack Class: {} ({})", className, attackClass);
        log.info("Confidence: {} (Threshold: {})", confidence, confidenceThreshold);
        log.info("WouldTrigger: {}", wouldTrigger);
        log.info("Inference Latency: {} ns", result.getLatencyNs());
        log.info("Pipeline Latency: {} ns", pipelineLatency);
        
        // Telemetry logging will eventually map to a proper Telemetry Registry
        // For now, OSGi logging fulfills the shadow inference observation requirement
    }
    
    private String mapClassToString(int predictedClass) {
        switch (predictedClass) {
            case 0: return "Benign";
            case 1: return "DoS/DDoS";
            case 2: return "Probe";
            case 3: return "Web Attack";
            case 4: return "Infiltration";
            case 5: return "Botnet"; // Adjust according to actual dataset classes
            default: return "Unknown (" + predictedClass + ")";
        }
    }
}

package org.sdnsentinel.security.impl.ml;

import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.Device;
import org.onosproject.net.device.DeviceService;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.service.ml.FeatureExtractor;
import org.sdnsentinel.security.service.ml.ShadowInferenceService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Periodically polls ONOS FlowRuleService to gather active datapath statistics.
 * Injects statistics into FlowAccumulators, extracts 40 ML features, and forwards
 * to the ShadowInferenceService for telemetry logging.
 * Does NOT interact with Trust or Enforcement layers (Strict Phase 12.4 Boundary).
 */
@Component(immediate = true)
public class MLTelemetryCollectorImpl {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowRuleService flowRuleService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected DeviceService deviceService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FeatureExtractor featureExtractor;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ShadowInferenceService shadowInferenceService;

    private ScheduledExecutorService executorService;
    private final ConcurrentHashMap<String, FlowAccumulator> activeFlows = new ConcurrentHashMap<>();

    @Activate
    protected void activate() {
        log.info("Activating MLTelemetryCollectorImpl (Phase 12.4 Shadow Mode Telemetry)...");
        executorService = Executors.newSingleThreadScheduledExecutor();
        // Poll every 5 seconds
        executorService.scheduleAtFixedRate(this::pollFlowStatistics, 5, 5, TimeUnit.SECONDS);
        log.info("MLTelemetryCollectorImpl activated.");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating MLTelemetryCollectorImpl...");
        if (executorService != null) {
            executorService.shutdown();
        }
        activeFlows.clear();
        log.info("MLTelemetryCollectorImpl deactivated.");
    }

    private void pollFlowStatistics() {
        try {
            long nowMs = System.currentTimeMillis();
            
            // 1. Sweep all devices and flows
            Iterable<Device> devices = deviceService.getDevices();
            for (Device device : devices) {
                Iterable<FlowEntry> entries = flowRuleService.getFlowEntries(device.id());
                for (FlowEntry entry : entries) {
                    
                    // Filter out controller rules, ARP, LLDP, etc.
                    // For now, process all application flows
                    if (entry.appId() == 0) continue; 
                    
                    // Extract match fields (src mac, dst mac)
                    // ... (Implementation of mapping FlowEntry to packet events goes here)
                    // This will feed entry.bytes() and entry.packets() into the accumulator
                    
                    // TODO: Implement the translation of ONOS flow deltas to packet-level Welford events
                }
            }
            
            // 2. Extract features and run Shadow Inference for active flows
            for (FlowAccumulator acc : activeFlows.values()) {
                // Ignore flows that haven't gathered enough packets to be meaningful
                if (acc.getFwdPacketCount() + acc.getBwdPacketCount() < 2) continue;

                // Extract CIC-IDS features
                FlowFeatureVector featureVector = featureExtractor.extract(acc);
                
                // Wrap in MLContext
                MLContext mlContext = new MLContext(
                        null, // HostId
                        null, // DeviceId
                        acc.getSourceMac(),
                        null, // VlanId
                        java.time.Instant.now(),
                        featureVector
                );
                
                // Trigger shadow pipeline (Logging only)
                shadowInferenceService.processShadowInference(mlContext);
            }
        } catch (Exception e) {
            log.error("Error during ML telemetry polling loop", e);
        }
    }
}

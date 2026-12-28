package org.sdnsentinel.security.impl.ml;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.event.EnforcementEvent;
import org.sdnsentinel.security.event.EnforcementEventListener;
import org.sdnsentinel.security.event.EnforcementEventService;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.ml.EvaluationResult;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.model.ml.PredictionResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Diagnostic component for Phase 10.3 Stage B verification.
 * Logs ML inference results and asynchronously correlates ONOS Enforcement events
 * by matching the Flow ID (used as the correlation ID).
 */
@Component(immediate = true, service = LiveRegressionLogger.class)
public class LiveRegressionLogger implements EnforcementEventListener {

    private final Logger log = LoggerFactory.getLogger(getClass());
    private static final String RESULTS_FILE = "/home/mahanth-s/sdnproject/data/verification/live_e2e_results.json";

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected EnforcementEventService enforcementEventService;

    private final Map<String, Map<String, Object>> flowRecords = new ConcurrentHashMap<>();
    private final ObjectMapper mapper = new ObjectMapper();

    @Activate
    protected void activate() {
        log.info("Activating LiveRegressionLogger...");
        enforcementEventService.addListener(this);
        log.info("LiveRegressionLogger started. Logging to: {}", RESULTS_FILE);
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating LiveRegressionLogger...");
        enforcementEventService.removeListener(this);
        flushRecords();
        log.info("LiveRegressionLogger stopped.");
    }

    /**
     * Called by FlowStateMachineManagerImpl immediately after evaluation.
     */
    public void logFlowEvaluation(FlowContext context, PredictionResult prediction, EvaluationResult eval, float baselineTrustScore) {
        String flowId = context.getFlowKey();
        
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("flow_id", flowId);
        
        long packetCount = context.getAccumulator().getFwdPacketCount() + context.getAccumulator().getBwdPacketCount();
        record.put("packet_count", packetCount);
        
        // Extract features (if present in context, else we only have it in MLPacketProcessor)
        // Wait, MLPacketProcessor creates the FlowFeatureVector, but does FlowContext store it?
        // Let's assume the FlowContext doesn't store the exact 40 features, we might need to extract them here or pass them.
        
        // Since we don't have the 40 features here directly, we will let MLInferenceService pass it or we re-extract.
        // Actually, for verification we need the features. Let's add double[] features to the signature.
        
        record.put("anomaly_score", prediction.getAnomalyScore());
        record.put("is_anomaly", prediction.isOutlier());
        record.put("predicted_class", prediction.getPredictedClass());
        record.put("confidence", prediction.getConfidence());
        
        double prob0 = prediction.getPredictedClass() == 0 ? prediction.getConfidence() : 1.0 - prediction.getConfidence();
        double prob1 = prediction.getPredictedClass() == 1 ? prediction.getConfidence() : 1.0 - prediction.getConfidence();
        record.put("probability_vector", new double[] { prob0, prob1 });
        
        record.put("baseline_trust_score", baselineTrustScore);
        record.put("policy_decision", eval.getResultingState() != null ? eval.getResultingState().name() : "NONE");
        record.put("execution_latency_ns", prediction.getLatencyNs());
        
        // Placeholders for async data
        record.put("onos_rule_id", "PENDING");
        record.put("ovs_flow_id", "PENDING");

        flowRecords.put(flowId, record);
        flushRecords(); // Dump aggressively for diagnostic capture
    }

    public void logFeatures(String flowId, double[] features) {
        Map<String, Object> record = flowRecords.computeIfAbsent(flowId, k -> new LinkedHashMap<>());
        record.put("features", features);
        record.put("flow_id", flowId);
    }

    @Override
    public void event(EnforcementEvent event) {
        if (event.type() == EnforcementEvent.Type.INSTALLED) {
            EnforcementTransactionRecord subject = event.subject();
            // The flowKey is passed as the correlationId when triggering Enforcement
            String flowId = subject.getCorrelationId();
            
            if (flowRecords.containsKey(flowId)) {
                Map<String, Object> record = flowRecords.get(flowId);
                // The Execution ID is often the ONOS rule/transaction ID
                record.put("onos_rule_id", subject.getExecutionId());
                record.put("ovs_flow_id", subject.getExecutionId()); // OVS Flow ID is typically mapped 1:1 in this framework
                record.put("enforcement_latency_ms", subject.getDurationMs());
                flushRecords();
            }
        }
    }

    private synchronized void flushRecords() {
        try {
            List<Map<String, Object>> out = new ArrayList<>(flowRecords.values());
            File file = new File(RESULTS_FILE);
            file.getParentFile().mkdirs();
            mapper.writerWithDefaultPrettyPrinter().writeValue(file, out);
        } catch (IOException e) {
            log.error("Failed to write LiveRegressionLogger results", e);
        }
    }
}

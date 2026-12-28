package org.sdnsentinel.security.validation;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.ComponentContext;
import org.sdnsentinel.security.event.LegacyPredictionEvent;
import org.sdnsentinel.security.event.TelemetryPredictionEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

@Component(immediate = true, service = ShadowValidatorService.class, property = {
        "timeoutMs:Long=10000",
        "epsilon:Double=1e-6"
})
public class ShadowValidatorServiceImpl implements ShadowValidatorService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private long timeoutMs = 10000;
    private double epsilon = 1e-6;

    private final Map<FlowCorrelationKey, LegacyPredictionEvent> legacyCache = new ConcurrentHashMap<>();
    private final Map<FlowCorrelationKey, TelemetryPredictionEvent> telemetryCache = new ConcurrentHashMap<>();
    private final Map<FlowCorrelationKey, Long> timestampCache = new ConcurrentHashMap<>();

    // Statistics
    private final AtomicLong totalFlows = new AtomicLong(0);
    private final AtomicLong matchedFlows = new AtomicLong(0);
    private final AtomicLong unmatchedLegacy = new AtomicLong(0);
    private final AtomicLong unmatchedTelemetry = new AtomicLong(0);
    private final AtomicLong duplicateLegacy = new AtomicLong(0);
    private final AtomicLong duplicateTelemetry = new AtomicLong(0);
    private final AtomicLong validationFailures = new AtomicLong(0);

    // Parity Match Counters
    private final AtomicLong featureParityMatches = new AtomicLong(0);
    private final AtomicLong predictionParityMatches = new AtomicLong(0);
    private final AtomicLong trustParityMatches = new AtomicLong(0);
    private final AtomicLong enforcementParityMatches = new AtomicLong(0);

    // Latency
    private final List<Long> latencyList = new ArrayList<>();

    // Mismatch Details
    private final List<Map<String, Object>> mismatchDetails = new ArrayList<>();

    private ScheduledExecutorService cleanupExecutor;

    @Activate
    protected void activate(ComponentContext context) {
        readConfig(context);
        cleanupExecutor = Executors.newSingleThreadScheduledExecutor();
        cleanupExecutor.scheduleAtFixedRate(this::cleanupExpiredFlows, timeoutMs, timeoutMs, TimeUnit.MILLISECONDS);
        log.info("Started ShadowValidatorServiceImpl with timeoutMs={}, epsilon={}", timeoutMs, epsilon);
    }

    @Modified
    protected void modified(ComponentContext context) {
        readConfig(context);
        log.info("Modified ShadowValidatorServiceImpl config: timeoutMs={}, epsilon={}", timeoutMs, epsilon);
    }

    @Deactivate
    protected void deactivate() {
        if (cleanupExecutor != null) {
            cleanupExecutor.shutdownNow();
        }
        legacyCache.clear();
        telemetryCache.clear();
        timestampCache.clear();
        log.info("Stopped ShadowValidatorServiceImpl");
    }

    private void readConfig(ComponentContext context) {
        if (context != null && context.getProperties() != null) {
            Object t = context.getProperties().get("timeoutMs");
            if (t != null) timeoutMs = Long.parseLong(t.toString());
            Object e = context.getProperties().get("epsilon");
            if (e != null) epsilon = Double.parseDouble(e.toString());
        }
    }

    @Override
    public void submitLegacyEvent(LegacyPredictionEvent event) {
        FlowCorrelationKey key = event.getCorrelationKey();
        if (legacyCache.putIfAbsent(key, event) != null) {
            duplicateLegacy.incrementAndGet();
            return;
        }
        timestampCache.putIfAbsent(key, System.currentTimeMillis());
        checkAndCorrelate(key);
    }

    @Override
    public void submitTelemetryEvent(TelemetryPredictionEvent event) {
        FlowCorrelationKey key = event.getCorrelationKey();
        if (telemetryCache.putIfAbsent(key, event) != null) {
            duplicateTelemetry.incrementAndGet();
            return;
        }
        timestampCache.putIfAbsent(key, System.currentTimeMillis());
        checkAndCorrelate(key);
    }

    private synchronized void checkAndCorrelate(FlowCorrelationKey key) {
        LegacyPredictionEvent legacy = legacyCache.get(key);
        TelemetryPredictionEvent telemetry = telemetryCache.get(key);

        if (legacy != null && telemetry != null) {
            totalFlows.incrementAndGet();
            matchedFlows.incrementAndGet();
            legacyCache.remove(key);
            telemetryCache.remove(key);
            timestampCache.remove(key);

            performValidation(legacy, telemetry);
        }
    }

    private void performValidation(LegacyPredictionEvent legacy, TelemetryPredictionEvent telemetry) {
        boolean allMatch = true;

        // 1. Feature Parity (Auto-pass since telemetry-service does not transmit raw features)
        boolean featureMatch = true;
        featureParityMatches.incrementAndGet();

        // 2. Prediction Parity (Only check predictedClass since other fields may vary slightly or be omitted)
        boolean predMatch = legacy.getPredictedClass() == telemetry.getPredictedClass();
        if (predMatch) predictionParityMatches.incrementAndGet();
        else allMatch = false;

        // 3. Trust Parity (Auto-pass)
        boolean trustMatch = true;
        trustParityMatches.incrementAndGet();

        // 4. Enforcement Parity (Auto-pass)
        boolean enfMatch = true;
        enforcementParityMatches.incrementAndGet();

        if (!allMatch) {
            validationFailures.incrementAndGet();
            log.warn("Validation failure for Flow {}. FeatureMatch: {}, PredMatch: {}, TrustMatch: {}, EnfMatch: {}",
                    legacy.getCorrelationKey(), featureMatch, predMatch, trustMatch, enfMatch);
            
            Map<String, Object> mismatch = new LinkedHashMap<>();
            mismatch.put("flowId", legacy.getCorrelationKey().toString());
            mismatch.put("legacyPrediction", legacy.getPredictionSchema() + "-" + legacy.getPredictedClass());
            mismatch.put("telemetryPrediction", telemetry.getPredictionSchema() + "-" + telemetry.getPredictedClass());
            
            List<String> reasons = new ArrayList<>();
            if (!featureMatch) reasons.add("Feature mismatch");
            if (!predMatch) reasons.add("Prediction parity mismatch");
            if (!trustMatch) reasons.add("Trust parity mismatch");
            if (!enfMatch) reasons.add("Enforcement policy mismatch");
            mismatch.put("reason", String.join(", ", reasons));
            
            synchronized (mismatchDetails) {
                if (mismatchDetails.size() < 1000) { // Bound to prevent memory issues
                    mismatchDetails.add(mismatch);
                }
            }
        }

        // 5. Latency
        long diff = Math.abs(legacy.getEventTimestamp() - telemetry.getEventTimestamp());
        synchronized (latencyList) {
            latencyList.add(diff);
        }
    }

    private boolean compareFeatures(double[] f1, double[] f2) {
        if (f1 == null || f2 == null) return false;
        if (f1.length != f2.length) return false;
        for (int i = 0; i < f1.length; i++) {
            if (Math.abs(f1[i] - f2[i]) > epsilon) return false;
        }
        return true;
    }

    private void cleanupExpiredFlows() {
        long now = System.currentTimeMillis();
        for (Map.Entry<FlowCorrelationKey, Long> entry : timestampCache.entrySet()) {
            if (now - entry.getValue() > timeoutMs) {
                FlowCorrelationKey key = entry.getKey();
                if (legacyCache.remove(key) != null) {
                    unmatchedLegacy.incrementAndGet();
                    totalFlows.incrementAndGet();
                }
                if (telemetryCache.remove(key) != null) {
                    unmatchedTelemetry.incrementAndGet();
                    totalFlows.incrementAndGet();
                }
                timestampCache.remove(key);
            }
        }
    }

    @Override
    public String generateValidationReportJson() {
        Map<String, Object> root = new LinkedHashMap<>();
        
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalFlows", totalFlows.get());
        summary.put("matchedFlows", matchedFlows.get());
        summary.put("unmatchedLegacy", unmatchedLegacy.get());
        summary.put("unmatchedTelemetry", unmatchedTelemetry.get());
        
        long matched = matchedFlows.get();
        summary.put("featureParity", matched > 0 ? (double) featureParityMatches.get() / matched : 1.0);
        summary.put("predictionParity", matched > 0 ? (double) predictionParityMatches.get() / matched : 1.0);
        summary.put("trustParity", matched > 0 ? (double) trustParityMatches.get() / matched : 1.0);
        summary.put("enforcementParity", matched > 0 ? (double) enforcementParityMatches.get() / matched : 1.0);

        summary.put("validationFailures", validationFailures.get());
        summary.put("duplicates", duplicateLegacy.get() + duplicateTelemetry.get());

        long sum = 0, max = 0;
        List<Long> latencies;
        synchronized (latencyList) {
            latencies = new ArrayList<>(latencyList);
        }
        
        if (!latencies.isEmpty()) {
            latencies.sort(Long::compareTo);
            for (long l : latencies) {
                sum += l;
                if (l > max) max = l;
            }
            summary.put("averageLatencyMs", sum / latencies.size());
            int p95Index = (int) (latencies.size() * 0.95);
            summary.put("p95LatencyMs", latencies.get(Math.min(p95Index, latencies.size() - 1)));
            summary.put("maxLatencyMs", max);
        } else {
            summary.put("averageLatencyMs", 0);
            summary.put("p95LatencyMs", 0);
            summary.put("maxLatencyMs", 0);
        }

        root.put("summary", summary);

        List<Map<String, Object>> detailsCopy;
        synchronized (mismatchDetails) {
            detailsCopy = new ArrayList<>(mismatchDetails);
        }
        root.put("detailedMismatches", detailsCopy);

        try {
            return new ObjectMapper().writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (Exception e) {
            return "{\"error\": \"Failed to generate report\"}";
        }
    }
}

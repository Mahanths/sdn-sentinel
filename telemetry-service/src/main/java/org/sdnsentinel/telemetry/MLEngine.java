package org.sdnsentinel.telemetry;

import org.sdnsentinel.ml.FeatureExtractor;
import org.sdnsentinel.ml.FlowAccumulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.OutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.UUID;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.HashMap;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.nio.charset.StandardCharsets;

public class MLEngine {
    private static final Logger log = LoggerFactory.getLogger(MLEngine.class);
    private final FeatureExtractor featureExtractor;
    private final TinyFlowQualifier tinyFlowQualifier;
    private final TelemetryMetrics metrics;
    private final TelemetryConfig config;
    private final PredictionPublisher publisher;
    private final String modelVersion = "v3.0.0";
    private final String featureSchema = "2026.07.1";
    private final String modelName = "HybridML";
    private final ObjectMapper mapper = new ObjectMapper();

    private String mlUrl = "http://127.0.0.1:5001/batch_predict";
    public void setMlUrl(String url) { this.mlUrl = url; }
    
    private final BlockingQueue<BatchRecord> queue;
    private final ScheduledExecutorService batchWorker;
    private static final int MAX_BATCH_SIZE = 100;
    
    private static class BatchRecord {
        final ObjectNode payload;
        final FlowAccumulator flow;
        BatchRecord(ObjectNode payload, FlowAccumulator flow) {
            this.payload = payload;
            this.flow = flow;
        }
    }

    public MLEngine(TelemetryConfig config, TelemetryMetrics metrics, PredictionPublisher publisher) {
        this.config = config;
        this.metrics = metrics;
        this.publisher = publisher;
        this.featureExtractor = new FeatureExtractor();
        this.tinyFlowQualifier = new TinyFlowQualifier(config, metrics);
        
        this.queue = new ArrayBlockingQueue<>(50000);
        this.batchWorker = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "Telemetry-Batch-Worker");
            t.setDaemon(true);
            return t;
        });
        
        this.batchWorker.scheduleAtFixedRate(this::flushBatch, 500, 500, TimeUnit.MILLISECONDS);
        log.info("Initialized Phase 4C Batched MLEngine.");
    }
    
    // Kept for backward compatibility with older callers
    public MLEngine(TelemetryConfig config, TelemetryMetrics metrics) {
        this(config, metrics, null);
    }

    public void enqueueForEvaluation(FlowAccumulator flow) {
        if (!tinyFlowQualifier.isQualified(flow)) {
            return;
        }
        
        metrics.qualifiedFlowsSentToML.incrementAndGet();

        try {
            metrics.featuresRequested.incrementAndGet();
            Map<String, Double> featuresMap = featureExtractor.extractAll(flow);
            metrics.featuresGenerated.incrementAndGet();
            
            ObjectNode payload = mapper.createObjectNode();
            
            // Extract IP/MAC for Phase 4C NetworkFlow schema
            String[] parts = flow.getFlowId().split("[:-]");
            if (parts.length >= 2) {
                payload.put("src_ip", parts[0]);
                payload.put("dst_ip", parts[1]);
            }
            payload.put("mac", flow.getSourceMac());
            payload.put("flow_id", flow.getFlowId());
            
            ObjectNode featuresDict = payload.putObject("features");
            for (Map.Entry<String, Double> entry : featuresMap.entrySet()) {
                featuresDict.put(entry.getKey(), entry.getValue());
            }

            try {
                java.nio.file.Files.write(java.nio.file.Paths.get("java_features.json"), (flow.getFlowId() + " " + featuresDict.toString() + "\n").getBytes(), java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
            } catch (Exception e) {}
            // Phase 4B: Serialize raw packet observations for shadow validation
            ArrayNode obsArray = payload.putArray("packet_observations");
            for (FlowAccumulator.PacketObservation obs : flow.getPacketObservations()) {
                ObjectNode obsNode = mapper.createObjectNode();
                obsNode.put("ts", obs.timestampMs);
                obsNode.put("len", obs.packetSizeBytes);
                obsNode.put("fwd", obs.isForward);
                obsNode.put("hdr", obs.headerLen);
                obsNode.put("psh", obs.hasPsh);
                obsNode.put("urg", obs.hasUrg);
                obsNode.put("win", obs.tcpWindowSize);
                obsArray.add(obsNode);
            }
            payload.put("observations_truncated", flow.isObservationsTruncated());

            BatchRecord record = new BatchRecord(payload, flow);
            if (!queue.offer(record)) {
                metrics.mlBatchQueueDropped.incrementAndGet();
                log.warn("ML Batch queue saturated! Dropping flow evaluation for {}", flow.getFlowId());
            } else {
                metrics.mlBatchQueueDepth.set(queue.size());
                if (queue.size() >= MAX_BATCH_SIZE) {
                    batchWorker.submit(this::flushBatch);
                }
            }
        } catch (Exception e) {
            metrics.featuresFailed.incrementAndGet();
            log.error("Error preparing flow {} for batch ML", flow.getFlowId(), e);
        }
    }

    private synchronized void flushBatch() {
        if (queue.isEmpty()) return;
        
        List<BatchRecord> batch = new ArrayList<>();
        queue.drainTo(batch, MAX_BATCH_SIZE);
        if (batch.isEmpty()) return;
        
        metrics.mlBatchQueueDepth.set(queue.size());
        metrics.mlBatchSubmitted.incrementAndGet();
        metrics.mlBatchFlowsSubmitted.addAndGet(batch.size());
        
        long startNs = System.nanoTime();
        try {
            ObjectNode requestRoot = mapper.createObjectNode();
            ArrayNode flowsArray = requestRoot.putArray("flows");
            Map<String, FlowAccumulator> flowMap = new HashMap<>();
            
            for (BatchRecord record : batch) {
                flowsArray.add(record.payload);
                flowMap.put(record.flow.getFlowId(), record.flow);
            }
            
            URL url = new URL(mlUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setDoOutput(true);
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(10000); 
            
            conn.connect();
            try (OutputStream os = conn.getOutputStream()) {
                byte[] input = mapper.writeValueAsBytes(requestRoot);
                os.write(input, 0, input.length);
            }
            
            int responseCode = conn.getResponseCode();
            if (responseCode != 200) {
                metrics.mlBatchFlowsFailed.addAndGet(batch.size());
                log.error("Python Batch ML Backend returned HTTP {}", responseCode);
                return;
            }
            
            JsonNode response;
            try (InputStream is = conn.getInputStream()) {
                response = mapper.readTree(is);
            }
            
            long latencyMs = (System.nanoTime() - startNs) / 1_000_000;
            metrics.mlBatchLatency.record(latencyMs);
            
            JsonNode predictionsArray = response.path("predictions");
            int processedCount = 0;
            Map<String, Boolean> seenIds = new HashMap<>();
            
            if (predictionsArray.isArray()) {
                for (JsonNode item : predictionsArray) {
                    String flowId = item.path("flow_id").asText("");
                    if (flowId.isEmpty()) {
                        metrics.mlBatchResponseIncomplete.incrementAndGet();
                        log.warn("Batch response missing flow_id field.");
                        continue;
                    }
                    
                    if (seenIds.containsKey(flowId)) {
                        metrics.mlBatchResponseDuplicate.incrementAndGet();
                        log.warn("Duplicate flow_id in batch response: {}", flowId);
                        continue;
                    }
                    seenIds.put(flowId, true);
                    
                    FlowAccumulator flow = flowMap.get(flowId);
                    if (flow == null) {
                        metrics.mlBatchResponseIncomplete.incrementAndGet();
                        log.warn("Received prediction for unknown flow_id: {}", flowId);
                        continue;
                    }
                    
                    PredictionRequest req = new PredictionRequest();
                    req.setPredictionId(UUID.randomUUID().toString());
                    req.setTimestamp(System.currentTimeMillis());
                    req.setFlowId(flowId);
                    req.setHost(flow.getSourceMac()); 
                    req.setMac(flow.getSourceMac());
                    req.setModelName(modelName);
                    req.setModelVersion(modelVersion);
                    req.setFeatureSchema(featureSchema);
                    req.setPredictionSchema(featureSchema);
                    req.setCollectorId("telemetry-service-1");
                    req.setSequenceNumber(System.currentTimeMillis());
                    
                    int predictedClass = item.path("predicted_class").asInt(0);
                    req.setPredictedClass(predictedClass);
                    req.setPrediction(item.path("prediction").asText(predictedClass == 1 ? "Attack" : "Normal"));
                    req.setConfidence(item.path("confidence").asDouble(0.0));
                    req.setAnomalyScore(item.path("anomaly_score").asDouble(0.0));
                    req.setOutlier(item.path("outlier").asBoolean(false));
                    
                    if (this.publisher != null) {
                        this.publisher.publish(req);
                    }
                    try {
                        metrics.endSample(flowId);
                    } catch (Exception e) {
                        metrics.instrumentationFailures.incrementAndGet();
                    }
                    processedCount++;
                }
            }
            
            metrics.mlBatchFlowsSuccess.addAndGet(processedCount);
            if (processedCount < batch.size()) {
                metrics.mlBatchFlowsFailed.addAndGet(batch.size() - processedCount);
                log.warn("Batch size was {}, but only processed {} successful predictions.", batch.size(), processedCount);
            }
            
        } catch (Exception e) {
            metrics.mlBatchFlowsFailed.addAndGet(batch.size());
            if (e instanceof java.net.SocketTimeoutException) {
                metrics.mlBatchHttpTimeouts.incrementAndGet();
            }
            log.error("Error executing batch prediction", e);
        }
    }

    public void shutdown() {
        if (batchWorker != null) {
            while (!queue.isEmpty()) {
                flushBatch();
            }
            batchWorker.shutdown();
        }
    }

    // LEGACY EVALUATE (Preserved for backwards compatibility, strictly synchronous)
    public PredictionRequest evaluate(FlowAccumulator flow) {
        if (!tinyFlowQualifier.isQualified(flow)) {
            return null; 
        }
        
        metrics.qualifiedFlowsSentToML.incrementAndGet();

        long startNs = System.nanoTime();
        try {
            try {
                metrics.featuresRequested.incrementAndGet();
            } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
            
            long featStart = System.nanoTime();
            Map<String, Double> featuresMap;
            try {
                featuresMap = featureExtractor.extractAll(flow);
            } catch (Exception e) {
                try {
                    metrics.featuresFailed.incrementAndGet();
                } catch (Exception ex) { metrics.instrumentationFailures.incrementAndGet(); }
                throw e;
            }
            long featLatency = (System.nanoTime() - featStart) / 1000;
            
            try {
                metrics.featureExtractionLatency.record(featLatency);
                metrics.featuresGenerated.incrementAndGet();
                metrics.recordSampleTransition(flow.getFlowId(), "FeatureGenerated");
            } catch (Exception e) {
                metrics.instrumentationFailures.incrementAndGet();
            }
            
            ObjectNode payload = mapper.createObjectNode();
            payload.put("flow_id", flow.getFlowId());
            ObjectNode featuresDict = payload.putObject("features");
            for (Map.Entry<String, Double> entry : featuresMap.entrySet()) {
                featuresDict.put(entry.getKey(), entry.getValue());
            }

            URL url = new URL("http://127.0.0.1:5001/predict");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setDoOutput(true);
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(5000);

            try {
                metrics.mlHttpPostAttempted.incrementAndGet();
                metrics.recordSampleTransition(flow.getFlowId(), "PredictionSent");
            } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }

            long inferenceStartNs = System.nanoTime();
            long httpStart = System.nanoTime();
            conn.connect();
            long httpConnectEnd = System.nanoTime();
            try {
                metrics.httpConnectLatency.record((httpConnectEnd - httpStart) / 1000);
            } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }

            try (OutputStream os = conn.getOutputStream()) {
                byte[] input = mapper.writeValueAsBytes(payload);
                os.write(input, 0, input.length);
            }

            long httpResponseStart = System.nanoTime();
            int responseCode = conn.getResponseCode();
            long httpResponseEnd = System.nanoTime();
            try {
                metrics.httpResponseLatency.record((httpResponseEnd - httpResponseStart) / 1000);
            } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }

            if (responseCode != 200) {
                log.warn("Python ML Backend returned HTTP {}", responseCode);
                try {
                    metrics.mlHttpPostFailed.incrementAndGet();
                    metrics.httpFailedNon200.incrementAndGet();
                } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
                return null;
            }

            JsonNode response;
            try (InputStream is = conn.getInputStream()) {
                response = mapper.readTree(is);
            }
            long inferenceEndNs = System.nanoTime();
            
            try {
                metrics.mlHttpPostSucceeded.incrementAndGet();
                metrics.recordSampleTransition(flow.getFlowId(), "PredictionReturned");
                metrics.mlInferenceLatency.record((inferenceEndNs - inferenceStartNs) / 1000);
                metrics.mlPredictionsReturned.incrementAndGet();
            } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
            
            PredictionRequest req = new PredictionRequest();
            req.setPredictionId(UUID.randomUUID().toString());
            req.setTimestamp(System.currentTimeMillis());
            req.setFlowId(flow.getFlowId());
            
            req.setHost(flow.getSourceMac()); 
            req.setMac(flow.getSourceMac());
            
            req.setModelName(modelName);
            req.setModelVersion(modelVersion);
            req.setFeatureSchema(featureSchema);
            req.setPredictionSchema(featureSchema);
            req.setCollectorId("telemetry-service-1");
            req.setSequenceNumber(System.currentTimeMillis());
            
            int predictedClass = response.path("predicted_class").asInt(0);
            req.setPredictedClass(predictedClass);
            req.setPrediction(response.path("prediction").asText(predictedClass == 1 ? "Attack" : "Normal"));
            req.setConfidence(response.path("confidence").asDouble(0.0));
            req.setAnomalyScore(response.path("anomaly_score").asDouble(0.0));
            req.setOutlier(response.path("outlier").asBoolean(false));
            
            return req;
        } catch (Exception e) {
            metrics.mlHttpPostFailed.incrementAndGet();
            log.error("Error evaluating flow {} via REST", flow.getFlowId(), e);
            return null;
        }
    }
}

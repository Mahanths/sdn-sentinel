package org.sdnsentinel.telemetry;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;

public class PredictionPublisher {
    private static final Logger log = LoggerFactory.getLogger(PredictionPublisher.class);
    
    private final TelemetryConfig config;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String authHeader;
    private final TelemetryMetrics metrics;

    public PredictionPublisher(TelemetryConfig config, TelemetryMetrics metrics) {
        this.config = config;
        this.metrics = metrics;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.objectMapper = new ObjectMapper();
        this.objectMapper.registerModule(new JavaTimeModule());
        
        String auth = config.getOnosUser() + ":" + config.getOnosPassword();
        this.authHeader = "Basic " + Base64.getEncoder().encodeToString(auth.getBytes());
    }

    public boolean publish(PredictionRequest prediction) {
        long startNs = System.nanoTime();
        try {
            metrics.predictionPublishAttempted.incrementAndGet();
        } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
        
        try {
            if (config.getCsvOut() != null) {
                try (java.io.PrintWriter writer = new java.io.PrintWriter(new java.io.FileWriter(config.getCsvOut(), true))) {
                    writer.printf("%s,%f,%b,%d,%f,%d%n",
                            prediction.getFlowId(), prediction.getAnomalyScore(), prediction.isOutlier(), 
                            prediction.getPredictedClass(), prediction.getConfidence(), 0L);
                    writer.flush();
                }
            }
            
            String jsonPayload = objectMapper.writeValueAsString(prediction);
            
            if (config.isShadowMode()) {
                log.info("SHADOW MODE LOG - Target: {} | Class: {} ({}) | Score: {}", 
                         prediction.getHost(), prediction.getPredictedClass(), 
                         prediction.getPrediction(), prediction.getAnomalyScore());
                try {
                    metrics.predictionPublishSucceeded.incrementAndGet();
                    metrics.recordSampleTransition(prediction.getFlowId(), "Published");
                    metrics.publishLatency.record((System.nanoTime() - startNs) / 1000);
                } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
                return true;
            }

            String url = config.getOnosUrl() + config.getPredictionEndpoint();
            
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("Authorization", authHeader)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                log.info("[PIPELINE_TRACE] Successfully published prediction {} to ONOS. Response: {}", prediction.getPredictionId(), response.body());
                try {
                    metrics.predictionPublishSucceeded.incrementAndGet();
                    metrics.recordSampleTransition(prediction.getFlowId(), "Published");
                    metrics.publishLatency.record((System.nanoTime() - startNs) / 1000);
                } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
                return true;
            } else {
                try {
                    metrics.predictionPublishFailures.incrementAndGet();
                    metrics.publishLatency.record((System.nanoTime() - startNs) / 1000);
                } catch (Exception e) { metrics.instrumentationFailures.incrementAndGet(); }
                log.error("Failed to publish prediction {} to ONOS. Status: {}, Body: {}", 
                          prediction.getPredictionId(), response.statusCode(), response.body());
                return false;
            }
        } catch (Exception e) {
            try {
                metrics.predictionPublishFailures.incrementAndGet();
                metrics.publishLatency.record((System.nanoTime() - startNs) / 1000);
            } catch (Exception ex) { metrics.instrumentationFailures.incrementAndGet(); }
            log.error("Exception while publishing prediction {}", prediction.getPredictionId(), e);
            return false;
        }
    }
}

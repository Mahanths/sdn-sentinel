package org.sdnsentinel.telemetry;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.sdnsentinel.ml.FlowAccumulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.ConcurrentHashMap;
import java.util.HashMap;
import java.util.Map;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.lang.management.ThreadInfo;

public class TelemetryMetrics {
    private static final Logger log = LoggerFactory.getLogger(TelemetryMetrics.class);

    // ═══════════════════════════════════════════════
    // A. VOLUME
    // ═══════════════════════════════════════════════
    public final AtomicLong packetsCaptured = new AtomicLong();
    public final AtomicLong packetsFiltered = new AtomicLong();
    public final AtomicLong flowsCreated = new AtomicLong();

    public final AtomicLong tinyFlowsReceived = new AtomicLong();
    public final AtomicLong tinyFlowsQualified = new AtomicLong();
    public final AtomicLong tinyFlowsDiscarded = new AtomicLong();

    public final AtomicLong tinyTcpSyn = new AtomicLong();
    public final AtomicLong tinyUdp = new AtomicLong();
    public final AtomicLong tinyIcmp = new AtomicLong();

    public final AtomicLong qualifiedFlowsSentToML = new AtomicLong();
    public final AtomicLong mlPredictionsReturned = new AtomicLong();
    public final AtomicLong predictionPublishFailures = new AtomicLong();

    public final AtomicLong flowsCompleted = new AtomicLong();
    public final AtomicLong flowsCompletedByIdle = new AtomicLong();
    public final AtomicLong flowsCompletedByPktLimit = new AtomicLong();
    public final AtomicLong flowsCompletedByDuration = new AtomicLong();
    public final AtomicLong flowsFlushed = new AtomicLong();

    public final AtomicLong featuresRequested = new AtomicLong();
    public final AtomicLong featuresGenerated = new AtomicLong();
    public final AtomicLong featuresFailed = new AtomicLong();
    public final AtomicLong featuresWithNaN = new AtomicLong();
    public final AtomicLong featuresWithInfinity = new AtomicLong();
    public final AtomicLong featuresZeroVector = new AtomicLong();

    public final AtomicLong mlHttpPostAttempted = new AtomicLong();
    public final AtomicLong mlHttpPostSucceeded = new AtomicLong();
    public final AtomicLong mlHttpPostFailed = new AtomicLong();

    public final AtomicLong predictionPublishAttempted = new AtomicLong();
    public final AtomicLong predictionPublishSucceeded = new AtomicLong();

    // ═══════════════════════════════════════════════
    // EXECUTOR METRICS (Phase 3C)
    // ═══════════════════════════════════════════════
    public final AtomicLong executorQueueDepth = new AtomicLong();
    public final AtomicLong executorTasksSubmitted = new AtomicLong();
    public final AtomicLong executorTasksCompleted = new AtomicLong();
    public final AtomicLong executorTasksRejected = new AtomicLong();

    // ═══════════════════════════════════════════════
    // PHASE 4C: BATCH ML METRICS
    // ═══════════════════════════════════════════════
    public final AtomicLong mlBatchSubmitted = new AtomicLong();
    public final AtomicLong mlBatchFlowsSubmitted = new AtomicLong();
    public final AtomicLong mlBatchFlowsSuccess = new AtomicLong();
    public final AtomicLong mlBatchFlowsFailed = new AtomicLong();
    public final AtomicLong mlBatchHttpTimeouts = new AtomicLong();
    public final AtomicLong mlBatchQueueDepth = new AtomicLong();
    public final AtomicLong mlBatchQueueDropped = new AtomicLong();
    public final LatencyTracker mlBatchLatency = new LatencyTracker();
    public final AtomicLong mlBatchResponseIncomplete = new AtomicLong();
    public final AtomicLong mlBatchResponseDuplicate = new AtomicLong();

    // ═══════════════════════════════════════════════
    // B. TIMING
    // ═══════════════════════════════════════════════
    public final LatencyTracker assemblyLatency = new LatencyTracker();
    public final LatencyTracker qualificationLatency = new LatencyTracker();
    public final LatencyTracker mlInferenceLatency = new LatencyTracker();
    public final LatencyTracker flowLifetimeMs = new LatencyTracker();
    public final LatencyTracker featureExtractionLatency = new LatencyTracker();
    public final LatencyTracker httpConnectLatency = new LatencyTracker();
    public final LatencyTracker httpResponseLatency = new LatencyTracker();
    public final LatencyTracker publishLatency = new LatencyTracker();

    // ═══════════════════════════════════════════════
    // C. QUEUE HEALTH
    // ═══════════════════════════════════════════════
    public final AtomicInteger activeFlowCount = new AtomicInteger();
    public final AtomicInteger flowAge1s = new AtomicInteger();
    public final AtomicInteger flowAge5s = new AtomicInteger();
    public final AtomicInteger flowAge10s = new AtomicInteger();
    public final AtomicInteger flowAge30s = new AtomicInteger();
    public final AtomicInteger flowAge60s = new AtomicInteger();
    public final AtomicInteger flowAgeOver60s = new AtomicInteger();

    // ═══════════════════════════════════════════════
    // D. QUALITY — Rejection reasons
    // ═══════════════════════════════════════════════
    public final AtomicLong qualifierRejectedSourceParseNull = new AtomicLong();
    public final AtomicLong qualifierRejectedDstPortParseNull = new AtomicLong();
    public final AtomicLong qualifierRejectedBelowPortThreshold = new AtomicLong();

    public final AtomicLong httpFailedConnectTimeout = new AtomicLong();
    public final AtomicLong httpFailedReadTimeout = new AtomicLong();
    public final AtomicLong httpFailedNon200 = new AtomicLong();
    public final AtomicLong httpFailedException = new AtomicLong();
    public final AtomicLong instrumentationFailures = new AtomicLong();

    private final ScheduledExecutorService scheduler;
    private final ObjectMapper mapper;
    private ConcurrentHashMap<String, FlowAccumulator> activeFlowsReference;

    private static final class SampleContext {
        final long creationTimeMillis;
        final long creationNanoTime;
        final String firstThread;
        
        SampleContext(long creationTimeMillis, long creationNanoTime, String firstThread) {
            this.creationTimeMillis = creationTimeMillis;
            this.creationNanoTime = creationNanoTime;
            this.firstThread = firstThread;
        }
    }
    private final ConcurrentHashMap<String, SampleContext> sampledFlows;

    public TelemetryMetrics() {
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "telemetry-metrics");
            t.setDaemon(true);
            return t;
        });
        this.mapper = new ObjectMapper();
        this.sampledFlows = new ConcurrentHashMap<>();
        scheduler.scheduleAtFixedRate(this::logMetrics, 5, 5, TimeUnit.SECONDS);
    }
    
    public void setActiveFlowsReference(ConcurrentHashMap<String, FlowAccumulator> ref) {
        this.activeFlowsReference = ref;
    }

    public void reset() {
        packetsCaptured.set(0); packetsFiltered.set(0); flowsCreated.set(0);
        tinyFlowsReceived.set(0); tinyFlowsQualified.set(0); tinyFlowsDiscarded.set(0);
        tinyTcpSyn.set(0); tinyUdp.set(0); tinyIcmp.set(0);
        qualifiedFlowsSentToML.set(0); mlPredictionsReturned.set(0); predictionPublishFailures.set(0);
        flowsCompleted.set(0); flowsCompletedByIdle.set(0); flowsCompletedByPktLimit.set(0); flowsCompletedByDuration.set(0); flowsFlushed.set(0);
        featuresRequested.set(0); featuresGenerated.set(0); featuresFailed.set(0);
        featuresWithNaN.set(0); featuresWithInfinity.set(0); featuresZeroVector.set(0);
        mlHttpPostAttempted.set(0); mlHttpPostSucceeded.set(0); mlHttpPostFailed.set(0);
        predictionPublishAttempted.set(0); predictionPublishSucceeded.set(0);
        
        qualifierRejectedSourceParseNull.set(0); qualifierRejectedDstPortParseNull.set(0); qualifierRejectedBelowPortThreshold.set(0);
        httpFailedConnectTimeout.set(0); httpFailedReadTimeout.set(0); httpFailedNon200.set(0); httpFailedException.set(0);
        
        assemblyLatency.reset(); qualificationLatency.reset(); mlInferenceLatency.reset(); flowLifetimeMs.reset();
        featureExtractionLatency.reset(); httpConnectLatency.reset(); httpResponseLatency.reset(); publishLatency.reset();
        
        activeFlowCount.set(0); flowAge1s.set(0); flowAge5s.set(0);
        flowAge10s.set(0); flowAge30s.set(0); flowAge60s.set(0); flowAgeOver60s.set(0);
        instrumentationFailures.set(0);
        sampledFlows.clear();
        
        log.info("TELEMETRY_METRICS_RESET");
    }

    public void beginSample(String flowId, long creationTimeMs) {
        long ageMs = System.currentTimeMillis() - creationTimeMs;
        long creationNanoTime = System.nanoTime() - (ageMs * 1_000_000L);
        sampledFlows.put(flowId, new SampleContext(creationTimeMs, creationNanoTime, Thread.currentThread().getName()));
        recordSampleTransition(flowId, "Created");
    }

    public void recordSampleTransition(String flowId, String state) {
        SampleContext ctx = sampledFlows.get(flowId);
        if (ctx == null) return;
        long elapsedMs = (System.nanoTime() - ctx.creationNanoTime) / 1_000_000L;
        log.info("LIFECYCLE_SAMPLE | FlowID={} | State={} | Elapsed={}ms | Thread={} | WallTime={}", 
                 flowId, state, elapsedMs, Thread.currentThread().getName(), System.currentTimeMillis());
    }

    public void endSample(String flowId) {
        recordSampleTransition(flowId, "Completed");
        sampledFlows.remove(flowId);
    }

    private void computeFlowAgeHistogram() {
        if (activeFlowsReference == null) return;
        long now = System.currentTimeMillis();
        int a1=0, a5=0, a10=0, a30=0, a60=0, aOver=0;
        for (FlowAccumulator flow : activeFlowsReference.values()) {
            long ageSec = (now - flow.getLastPacketTimeMs()) / 1000;
            if (ageSec <= 1) a1++;
            else if (ageSec <= 5) a5++;
            else if (ageSec <= 10) a10++;
            else if (ageSec <= 30) a30++;
            else if (ageSec <= 60) a60++;
            else aOver++;
        }
        flowAge1s.set(a1); flowAge5s.set(a5); flowAge10s.set(a10);
        flowAge30s.set(a30); flowAge60s.set(a60); flowAgeOver60s.set(aOver);
        activeFlowCount.set(activeFlowsReference.size());
    }

    private void logMetrics() {
        try {
            computeFlowAgeHistogram();
            Map<String, Object> metrics = new HashMap<>();
            metrics.put("pipeline.timestamp", Instant.now().toString());
            
            // VOLUME
            metrics.put("pipeline.volume.packets.captured", packetsCaptured.get());
            metrics.put("pipeline.volume.packets.filtered", packetsFiltered.get());
            metrics.put("pipeline.volume.flows.created", flowsCreated.get());
            metrics.put("pipeline.volume.flows.completed", flowsCompleted.get());
            metrics.put("pipeline.volume.flows.completed.idle", flowsCompletedByIdle.get());
            metrics.put("pipeline.volume.flows.completed.pktlimit", flowsCompletedByPktLimit.get());
            metrics.put("pipeline.volume.flows.completed.duration", flowsCompletedByDuration.get());
            metrics.put("pipeline.volume.flows.flushed", flowsFlushed.get());
            
            // TINY FLOWS
            metrics.put("pipeline.volume.tinyflows.received", tinyFlowsReceived.get());
            metrics.put("pipeline.volume.tinyflows.qualified", tinyFlowsQualified.get());
            metrics.put("pipeline.volume.tinyflows.discarded", tinyFlowsDiscarded.get());
            metrics.put("pipeline.volume.tinyflows.tcp_syn", tinyTcpSyn.get());
            metrics.put("pipeline.volume.tinyflows.udp", tinyUdp.get());
            metrics.put("pipeline.volume.tinyflows.icmp", tinyIcmp.get());
            
            // ML / FEATURE EXTRACTION
            metrics.put("pipeline.volume.features.requested", featuresRequested.get());
            metrics.put("pipeline.volume.features.generated", featuresGenerated.get());
            metrics.put("pipeline.volume.features.failed", featuresFailed.get());
            metrics.put("pipeline.quality.features.nan", featuresWithNaN.get());
            metrics.put("pipeline.quality.features.infinity", featuresWithInfinity.get());
            metrics.put("pipeline.quality.features.zero_vector", featuresZeroVector.get());
            
            metrics.put("pipeline.volume.ml.sent", qualifiedFlowsSentToML.get());
            metrics.put("pipeline.volume.ml.returned", mlPredictionsReturned.get());
            
            metrics.put("pipeline.volume.http.attempted", mlHttpPostAttempted.get());
            metrics.put("pipeline.volume.http.succeeded", mlHttpPostSucceeded.get());
            metrics.put("pipeline.volume.http.failed", mlHttpPostFailed.get());
            
            // PUBLISHER
            metrics.put("pipeline.volume.publisher.attempted", predictionPublishAttempted.get());
            metrics.put("pipeline.volume.publisher.succeeded", predictionPublishSucceeded.get());
            metrics.put("pipeline.volume.publisher.failures", predictionPublishFailures.get());

            // EXECUTOR HEALTH (Phase 3C)
            metrics.put("pipeline.executor.queue.depth", executorQueueDepth.get());
            metrics.put("pipeline.executor.tasks.submitted", executorTasksSubmitted.get());
            metrics.put("pipeline.executor.tasks.completed", executorTasksCompleted.get());
            metrics.put("pipeline.executor.tasks.rejected", executorTasksRejected.get());

            // QUEUE HEALTH
            metrics.put("pipeline.queue.active_flows", activeFlowCount.get());
            metrics.put("pipeline.queue.flow_age.1s", flowAge1s.get());
            metrics.put("pipeline.queue.flow_age.5s", flowAge5s.get());
            metrics.put("pipeline.queue.flow_age.10s", flowAge10s.get());
            metrics.put("pipeline.queue.flow_age.30s", flowAge30s.get());
            metrics.put("pipeline.queue.flow_age.60s", flowAge60s.get());
            metrics.put("pipeline.queue.flow_age.over60s", flowAgeOver60s.get());

            // QUALITY
            metrics.put("pipeline.quality.qualifier.reject.source_parse", qualifierRejectedSourceParseNull.get());
            metrics.put("pipeline.quality.qualifier.reject.dstport_parse", qualifierRejectedDstPortParseNull.get());
            metrics.put("pipeline.quality.qualifier.reject.port_threshold", qualifierRejectedBelowPortThreshold.get());
            
            metrics.put("pipeline.quality.http.timeout.connect", httpFailedConnectTimeout.get());
            metrics.put("pipeline.quality.http.timeout.read", httpFailedReadTimeout.get());
            metrics.put("pipeline.quality.http.error.non200", httpFailedNon200.get());
            metrics.put("pipeline.quality.http.error.exception", httpFailedException.get());
            
            metrics.put("pipeline.instrumentation.failure", instrumentationFailures.get());

            // TIMING
            metrics.put("pipeline.timing.assembly_latency", assemblyLatency.getStats());
            metrics.put("pipeline.timing.qualification_latency", qualificationLatency.getStats());
            metrics.put("pipeline.timing.ml_inference_latency", mlInferenceLatency.getStats());
            metrics.put("pipeline.timing.flow_lifetime_ms", flowLifetimeMs.getStats());
            metrics.put("pipeline.timing.feature_extraction_latency", featureExtractionLatency.getStats());
            metrics.put("pipeline.timing.http_connect_latency", httpConnectLatency.getStats());
            metrics.put("pipeline.timing.http_response_latency", httpResponseLatency.getStats());
            metrics.put("pipeline.timing.publish_latency", publishLatency.getStats());

            // JVM THREAD METRICS (Phase 4A-4)
            try {
                ThreadMXBean threadBean = ManagementFactory.getThreadMXBean();
                metrics.put("pipeline.jvm.threads.total", threadBean.getThreadCount());
                metrics.put("pipeline.jvm.threads.peak", threadBean.getPeakThreadCount());
                metrics.put("pipeline.jvm.threads.daemon", threadBean.getDaemonThreadCount());
                
                int executorThreads = 0;
                long[] threadIds = threadBean.getAllThreadIds();
                ThreadInfo[] infos = threadBean.getThreadInfo(threadIds);
                StringBuilder threadNames = new StringBuilder();
                for (ThreadInfo info : infos) {
                    if (info != null) {
                        String name = info.getThreadName();
                        threadNames.append(name).append(",");
                        if (name.startsWith("pool-")) {
                            executorThreads++;
                        }
                    }
                }
                metrics.put("pipeline.jvm.threads.executor", executorThreads);
                metrics.put("pipeline.jvm.threads.names", threadNames.toString());
            } catch (Exception e) {
                // Ignore JMX errors
            }

            String json = mapper.writeValueAsString(metrics);
            log.info("TELEMETRY_METRICS: {}", json);
        } catch (Exception e) {
            instrumentationFailures.incrementAndGet();
            log.error("Failed to log metrics", e);
        }
    }

    public void shutdown() {
        scheduler.shutdown();
    }

    public static class LatencyTracker {
        private static final int MAX_SAMPLES = 10000;
        private final long[] samples = new long[MAX_SAMPLES];
        private final AtomicInteger index = new AtomicInteger(0);

        public void record(long durationUs) {
            int idx = index.getAndIncrement() % MAX_SAMPLES;
            if (idx < 0) {
                idx = Math.abs(idx) % MAX_SAMPLES;
            }
            samples[idx] = durationUs;
        }
        
        public void reset() {
            index.set(0);
        }

        public Map<String, Long> getStats() {
            int count = Math.min(index.get(), MAX_SAMPLES);
            Map<String, Long> stats = new HashMap<>();
            if (count == 0) {
                stats.put("avg", 0L); stats.put("p95", 0L);
                stats.put("p99", 0L); stats.put("max", 0L);
                return stats;
            }

            long[] currentSamples = new long[count];
            System.arraycopy(samples, 0, currentSamples, 0, count);
            Arrays.sort(currentSamples);

            long sum = 0;
            for (long s : currentSamples) sum += s;

            stats.put("avg", sum / count);
            stats.put("p95", currentSamples[Math.max(0, (int) (count * 0.95) - 1)]);
            stats.put("p99", currentSamples[Math.max(0, (int) (count * 0.99) - 1)]);
            stats.put("max", currentSamples[count - 1]);

            return stats;
        }
    }
}

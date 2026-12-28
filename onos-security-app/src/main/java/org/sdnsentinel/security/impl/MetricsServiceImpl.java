package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.sdnsentinel.security.service.MetricsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.stream.Collectors;

/**
 * Basic implementation of MetricsService to satisfy OSGi dependencies for ML components.
 */
@Component(immediate = true, service = MetricsService.class)
public class MetricsServiceImpl implements MetricsService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private final ConcurrentHashMap<String, LongAdder> counters = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, LongAdder> latencies = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, LongAdder> executionCounts = new ConcurrentHashMap<>();

    @Activate
    protected void activate() {
        log.info("MetricsServiceImpl activated.");
        resetMetrics();
    }

    @Deactivate
    protected void deactivate() {
        log.info("MetricsServiceImpl deactivated.");
        counters.clear();
        latencies.clear();
        executionCounts.clear();
    }

    @Override
    public void recordLatency(String operationName, long latencyMs) {
        latencies.computeIfAbsent(operationName, k -> new LongAdder()).add(latencyMs);
        executionCounts.computeIfAbsent(operationName, k -> new LongAdder()).increment();
    }

    @Override
    public void incrementCounter(String counterName) {
        incrementCounter(counterName, 1);
    }

    @Override
    public void incrementCounter(String counterName, long delta) {
        counters.computeIfAbsent(counterName, k -> new LongAdder()).add(delta);
    }

    @Override
    public void recordFailure(String operationName, String reason) {
        incrementCounter("failure." + operationName + "." + reason);
    }

    @Override
    public Map<String, Object> getMetricsSnapshot() {
        Map<String, Object> snapshot = counters.entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().sum()));
                
        latencies.forEach((op, sum) -> {
            long count = executionCounts.getOrDefault(op, new LongAdder()).sum();
            double avg = count > 0 ? (double) sum.sum() / count : 0.0;
            snapshot.put("latency." + op + ".avg_ms", avg);
            snapshot.put("latency." + op + ".count", count);
        });
        
        return snapshot;
    }

    @Override
    public void resetMetrics() {
        counters.clear();
        latencies.clear();
        executionCounts.clear();
    }
}

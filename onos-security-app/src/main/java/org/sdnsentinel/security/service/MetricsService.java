package org.sdnsentinel.security.service;

import java.util.Map;

/**
 * Service interface managing real-time performance telemetry, operational counters,
 * enforcement latencies, retry frequencies, and failure statistics across all platform modules.
 * <p>
 * @Stage4ExtensionHook Stage 4/5 extension injection point for real-time Prometheus / Grafana telemetry export (`[STAGE-4/5-INSERTION-POINT]`).
 * @Stage5ExtensionHook Defines placeholder service contract for Stage 5 anomaly detection metrics and SLA tracking.
 */
public interface MetricsService {

    /**
     * Records the execution latency of an enforcement transaction or manager operation.
     *
     * @param operationName name of the operation (e.g. FlowManager.installBlockFlows)
     * @param latencyMs execution duration in milliseconds
     */
    void recordLatency(String operationName, long latencyMs);

    /**
     * Increments an operational counter by 1.
     *
     * @param counterName name of the counter (e.g. flow.install.success)
     */
    void incrementCounter(String counterName);

    /**
     * Increments an operational counter by a specified delta.
     *
     * @param counterName name of the counter
     * @param delta amount to add
     */
    void incrementCounter(String counterName, long delta);

    /**
     * Records an enforcement failure or rollback event.
     *
     * @param operationName name of the operation
     * @param reason failure description or exception type
     */
    void recordFailure(String operationName, String reason);

    /**
     * Retrieves a snapshot of all tracked operational metrics, counters, and average latencies.
     *
     * @return map of metric names to numerical or summary values
     */
    Map<String, Object> getMetricsSnapshot();

    /**
     * Resets all internal metric counters and timers.
     */
    void resetMetrics();
}

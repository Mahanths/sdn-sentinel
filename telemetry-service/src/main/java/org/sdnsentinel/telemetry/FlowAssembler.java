package org.sdnsentinel.telemetry;

import org.sdnsentinel.ml.FlowAccumulator;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.EthernetPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor.DiscardPolicy;
import java.util.Map;
import java.util.Iterator;

public class FlowAssembler {
    private static final Logger log = LoggerFactory.getLogger(FlowAssembler.class);

    private final TelemetryConfig config;
    private final MLEngine mlEngine;
    private final PredictionPublisher publisher;
    private final TelemetryMetrics metrics;
    private final ConcurrentHashMap<String, FlowAccumulator> activeFlows;
    private long lastCleanupTimeMs = 0;

    private final ThreadPoolExecutor exportExecutor;
    private final ScheduledExecutorService cleanupExecutor;

    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);

    public FlowAssembler(TelemetryConfig config, MLEngine mlEngine, PredictionPublisher publisher, TelemetryMetrics metrics) {
        this.config = config;
        this.mlEngine = mlEngine;
        this.publisher = publisher;
        this.metrics = metrics;
        this.activeFlows = new ConcurrentHashMap<>();
        
        ThreadFactory exportThreadFactory = new ThreadFactory() {
            private final AtomicInteger count = new AtomicInteger(1);
            public Thread newThread(Runnable r) {
                return new Thread(r, "Telemetry-Export-" + count.getAndIncrement());
            }
        };

        this.exportExecutor = new ThreadPoolExecutor(
            config.getExportCoreThreads(), config.getExportMaxThreads(), 60L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(config.getExportQueueSize()),
            exportThreadFactory,
            new java.util.concurrent.RejectedExecutionHandler() {
                @Override
                public void rejectedExecution(Runnable r, ThreadPoolExecutor executor) {
                    metrics.executorTasksRejected.incrementAndGet();
                    metrics.executorQueueDepth.set(executor.getQueue().size());
                    
                    // We can't easily extract the exact flow ID from the Runnable, but we can log the queue context
                    log.warn("Rejected flow evaluation task: queue={}, active={}, completed={}", 
                        executor.getQueue().size(), executor.getActiveCount(), executor.getCompletedTaskCount());
                }
            }
        );

        ThreadFactory cleanupThreadFactory = r -> new Thread(r, "Telemetry-Cleanup");
        this.cleanupExecutor = Executors.newSingleThreadScheduledExecutor(cleanupThreadFactory);
        this.cleanupExecutor.scheduleAtFixedRate(() -> {
            try {
                cleanupIdleFlows(System.currentTimeMillis());
            } catch (Exception e) {
                log.error("Error during scheduled flow cleanup", e);
            }
        }, 1, 1, TimeUnit.SECONDS);

        try {
            this.metrics.setActiveFlowsReference(this.activeFlows);
        } catch (Exception e) {
            this.metrics.instrumentationFailures.incrementAndGet();
        }
    }

    public void shutdown() {
        if (shuttingDown.compareAndSet(false, true)) {
            log.info("Shutting down FlowAssembler...");
            cleanupExecutor.shutdownNow();
        }
    }

    public void processPacket(Packet packet, long timestampMs) {
        if (packet == null) return;
        
        long startTimeNs = System.nanoTime();
        metrics.packetsCaptured.incrementAndGet();
        
        EthernetPacket ethPacket = packet.get(EthernetPacket.class);
        if (ethPacket == null) {
            log.warn("Packet is not Ethernet: {}", packet.getClass().getName());
            log.warn("Packet payload: {}", packet.getPayload() != null ? packet.getPayload().getClass().getName() : "null");
            metrics.assemblyLatency.record((System.nanoTime() - startTimeNs) / 1000);
            return;
        }

        // 1. Filter MAC Broadcast and Multicast (this covers LLDP, STP, ARP broadcast, etc. implicitly)
        byte[] dstMacBytes = ethPacket.getHeader().getDstAddr().getAddress();
        if ((dstMacBytes[0] & 1) == 1) { // LSB of first byte is 1 for Multicast/Broadcast
            metrics.packetsFiltered.incrementAndGet();
            metrics.assemblyLatency.record((System.nanoTime() - startTimeNs) / 1000);
            return;
        }

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);
        if (ipPacket == null) { // Ignores IPv6 ND, ARP, etc.
            metrics.packetsFiltered.incrementAndGet();
            metrics.assemblyLatency.record((System.nanoTime() - startTimeNs) / 1000);
            return;
        }
        
        // 2. Filter IP Multicast and Broadcast
        if (ipPacket.getHeader().getDstAddr().isMulticastAddress() 
            || ipPacket.getHeader().getDstAddr().getHostAddress().equals("255.255.255.255")) {
            metrics.packetsFiltered.incrementAndGet();
            metrics.assemblyLatency.record((System.nanoTime() - startTimeNs) / 1000);
            return;
        }

        String srcIp = ipPacket.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ipPacket.getHeader().getDstAddr().getHostAddress();
        String srcMac = ethPacket.getHeader().getSrcAddr().toString();
        String dstMac = ethPacket.getHeader().getDstAddr().toString();
        
        int srcPort = 0;
        int dstPort = 0;
        byte protocol = ipPacket.getHeader().getProtocol().value();

        TcpPacket outerTcp = packet.get(TcpPacket.class);
        if (outerTcp != null) {
            srcPort = outerTcp.getHeader().getSrcPort().valueAsInt();
            dstPort = outerTcp.getHeader().getDstPort().valueAsInt();
        } else {
            UdpPacket outerUdp = packet.get(UdpPacket.class);
            if (outerUdp != null) {
                srcPort = outerUdp.getHeader().getSrcPort().valueAsInt();
                dstPort = outerUdp.getHeader().getDstPort().valueAsInt();
            }
        }

        // Option B: Exclude srcPort from the flow key to group all rotating-port SYN floods into a single flow context
        String forwardKey = srcIp + "-" + dstIp + ":" + dstPort + "-" + protocol;
        String backwardKey = dstIp + "-" + srcIp + ":" + srcPort + "-" + protocol;
        
        String flowId;
        boolean preCalcIsForward = true;
        
        FlowAccumulator reverse = activeFlows.get(backwardKey);
        if (reverse != null) {
            flowId = backwardKey;
            preCalcIsForward = false;
        } else {
            flowId = forwardKey;
        }

        final int finalSrcPort = srcPort;
        final int finalDstPort = dstPort;

        activeFlows.compute(flowId, (k, flow) -> {
            if (flow == null) {
                flow = new FlowAccumulator(flowId, srcMac, dstMac, timestampMs);
                int activeCount = activeFlows.size() + 1;
                metrics.flowsCreated.incrementAndGet();
                log.info("NEW FLOW\nFlow ID: {}\nSource IP: {}\nDestination IP: {}\nSource Port: {}\nDestination Port: {}\nProtocol: {}\nCurrent Active Flow Count: {}", 
                    flowId, srcIp, dstIp, finalSrcPort, finalDstPort, protocol, activeCount);
            }
            // Use preCalcIsForward instead of MAC matching, to perfectly mimic validator
            boolean isForward = k.equals(forwardKey);
            
            boolean isPsh = false;
            boolean isUrg = false;
            int headerLen = 20; // default IPv4 inner header
            int payloadSize = 0;
            int tcpWindowSize = 0;
            
            TcpPacket innerTcp = packet.get(TcpPacket.class);
            UdpPacket innerUdp = packet.get(UdpPacket.class);
            
            if (innerTcp != null) {
                isPsh = innerTcp.getHeader().getPsh();
                isUrg = innerTcp.getHeader().getUrg();
                headerLen = innerTcp.getHeader().length();
                tcpWindowSize = innerTcp.getHeader().getWindowAsInt();
                if (innerTcp.getPayload() != null) {
                    payloadSize = innerTcp.getPayload().length();
                }
            } else if (innerUdp != null) {
                headerLen = innerUdp.getHeader().length();
                if (innerUdp.getPayload() != null) {
                    payloadSize = innerUdp.getPayload().length();
                }
            } else {
                if (ipPacket.getPayload() != null) {
                    payloadSize = ipPacket.getPayload().length();
                }
            }

            flow.recordPacket(isForward, payloadSize, timestampMs, headerLen, isPsh, isUrg, tcpWindowSize);
            return flow;
        });
        
        metrics.assemblyLatency.record((System.nanoTime() - startTimeNs) / 1000);
    }

    private void cleanupIdleFlows(long currentTimestampMs) {
        long timeout = config.getFlowIdleTimeoutMs();

        Iterator<String> it = activeFlows.keySet().iterator();
        while (it.hasNext()) {
            String flowId = it.next();
            final java.util.concurrent.atomic.AtomicReference<FlowAccumulator> flowToExport = new java.util.concurrent.atomic.AtomicReference<>();
            
            activeFlows.computeIfPresent(flowId, (k, v) -> {
                long currentAge = currentTimestampMs - v.getLastPacketTimeMs();
                long currentPkts = v.getFwdPacketCount() + v.getBwdPacketCount();
                long currentDuration = v.getFlowDurationMs();
                long maxPkts = config.getMaxFlowPackets();
                long maxDur = config.getMaxFlowDurationMs();
                if (currentAge > timeout || currentPkts >= maxPkts || currentDuration >= maxDur) {
                    flowToExport.set(v);
                    return null;
                }
                return v;
            });
            
            FlowAccumulator flow = flowToExport.get();
            if (flow != null) {
                long ageMs = currentTimestampMs - flow.getLastPacketTimeMs();
                long durationMs = flow.getFlowDurationMs();
                long totalPkts = flow.getFwdPacketCount() + flow.getBwdPacketCount();
                
                log.debug("Flow {} finalized (age: {}ms, pkts: {}, duration: {}ms). Evaluating.", 
                        flow.getFlowId(), ageMs, totalPkts, durationMs);
                        
                try {
                    long completedCount = metrics.flowsCompleted.incrementAndGet();
                    metrics.flowLifetimeMs.record(durationMs);
                    
                    if (ageMs > timeout) metrics.flowsCompletedByIdle.incrementAndGet();
                    else if (totalPkts >= config.getMaxFlowPackets()) metrics.flowsCompletedByPktLimit.incrementAndGet();
                    else metrics.flowsCompletedByDuration.incrementAndGet();
                    
                    if (completedCount % 1000 == 0) {
                        long creationTimeMs = flow.getLastPacketTimeMs() - flow.getFlowDurationMs();
                        metrics.beginSample(flow.getFlowId(), creationTimeMs);
                    }
                } catch (Exception e) {
                    metrics.instrumentationFailures.incrementAndGet();
                }

                metrics.executorTasksSubmitted.incrementAndGet();
                exportExecutor.submit(() -> {
                    try {
                        long t0 = System.currentTimeMillis();
                        mlEngine.enqueueForEvaluation(flow);
                        long t1 = System.currentTimeMillis();
                        
                        log.info("[PHASE-3-VALIDATION] Async Breakdown - Enqueue: {}ms", (t1 - t0));
                    } catch (Throwable t) {
                        log.error("Executor task failed for flow: {}", flow.getFlowId(), t);
                    } finally {
                        metrics.executorTasksCompleted.incrementAndGet();
                        metrics.executorQueueDepth.set(exportExecutor.getQueue().size());
                        try {
                            // Phase 4C: The final endSample is now handled in MLEngine batch worker
                            // when the prediction is successfully returned and published.
                        } catch (Exception e) {
                            metrics.instrumentationFailures.incrementAndGet();
                        }
                    }
                });
                metrics.executorQueueDepth.set(exportExecutor.getQueue().size());
            }
        }
    }

    public void flushAllFlows() {
        log.info("Flushing all {} remaining flows...", activeFlows.size());
        Iterator<Map.Entry<String, FlowAccumulator>> it = activeFlows.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, FlowAccumulator> entry = it.next();
            FlowAccumulator flow = entry.getValue();
            
            try {
                long completedCount = metrics.flowsCompleted.incrementAndGet();
                metrics.flowsFlushed.incrementAndGet();
                metrics.flowLifetimeMs.record(flow.getFlowDurationMs());
                
                if (completedCount % 1000 == 0) {
                    long creationTimeMs = flow.getLastPacketTimeMs() - flow.getFlowDurationMs();
                    metrics.beginSample(flow.getFlowId(), creationTimeMs);
                }
            } catch (Exception e) {
                metrics.instrumentationFailures.incrementAndGet();
            }
            
            metrics.executorTasksSubmitted.incrementAndGet();
            exportExecutor.submit(() -> {
                try {
                    mlEngine.enqueueForEvaluation(flow);
                } catch (Throwable t) {
                    log.error("Executor task failed for flow: {}", flow.getFlowId(), t);
                } finally {
                    metrics.executorTasksCompleted.incrementAndGet();
                    metrics.executorQueueDepth.set(exportExecutor.getQueue().size());
                    try {
                        // Phase 4C: endSample is handled in MLEngine
                    } catch (Exception e) {
                        metrics.instrumentationFailures.incrementAndGet();
                    }
                }
            });
            metrics.executorQueueDepth.set(exportExecutor.getQueue().size());
            
            it.remove();
        }
        
        exportExecutor.shutdown();
        try {
            log.info("Waiting up to {} seconds for {} remaining ML tasks to finish...", 
                    config.getShutdownTimeoutSeconds(), exportExecutor.getQueue().size());
            if (!exportExecutor.awaitTermination(config.getShutdownTimeoutSeconds(), TimeUnit.SECONDS)) {
                log.warn("Forcing shutdown of export executor ({} tasks abandoned).", exportExecutor.getQueue().size());
                exportExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            log.warn("Interrupted while waiting for export tasks to finish.");
            exportExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}

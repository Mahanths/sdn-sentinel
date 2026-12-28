package org.sdnsentinel.security.impl.ml;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.onlab.packet.IpAddress;
import org.onosproject.net.packet.PacketContext;
import org.sdnsentinel.security.model.ml.DestinationThreatAssessment;
import org.sdnsentinel.security.service.ml.TrafficAggregationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.Map;
import java.util.Set;

@Component(immediate = true, service = TrafficAggregationService.class)
public class DestinationTrackerServiceImpl implements TrafficAggregationService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private static class DstStats {
        int packetCount = 0;
        int newFlowCount = 0;
        Set<IpAddress> uniqueSources = ConcurrentHashMap.newKeySet();
    }

    private final Map<IpAddress, DstStats> currentWindow = new ConcurrentHashMap<>();
    private final Map<IpAddress, DstStats> previousWindow = new ConcurrentHashMap<>();
    
    private ScheduledExecutorService executor;

    @Activate
    protected void activate() {
        executor = Executors.newSingleThreadScheduledExecutor();
        // Rotate window every 3 seconds
        executor.scheduleAtFixedRate(this::rotateWindow, 3, 3, TimeUnit.SECONDS);
        log.info("DestinationTrackerServiceImpl activated.");
    }

    @Deactivate
    protected void deactivate() {
        if (executor != null) {
            executor.shutdownNow();
        }
        log.info("DestinationTrackerServiceImpl deactivated.");
    }

    private void rotateWindow() {
        previousWindow.clear();
        previousWindow.putAll(currentWindow);
        currentWindow.clear();
    }

    @Override
    public void processPacket(PacketContext context, boolean isNewFlow) {
        if (context.inPacket().parsed() == null || context.inPacket().parsed().getPayload() == null) {
            return;
        }

        try {
            org.onlab.packet.IPv4 ipv4 = (org.onlab.packet.IPv4) context.inPacket().parsed().getPayload();
            IpAddress dstIp = IpAddress.valueOf(ipv4.getDestinationAddress());
            IpAddress srcIp = IpAddress.valueOf(ipv4.getSourceAddress());

            currentWindow.compute(dstIp, (k, v) -> {
                if (v == null) v = new DstStats();
                v.packetCount++;
                if (isNewFlow) v.newFlowCount++;
                v.uniqueSources.add(srcIp);
                return v;
            });
        } catch (Exception e) {
            // Ignore non-IPv4 or malformed packets
        }
    }

    @Override
    public DestinationThreatAssessment getDestinationAssessment(IpAddress dstIp) {
        DstStats stats = previousWindow.get(dstIp);
        if (stats == null) {
            stats = currentWindow.getOrDefault(dstIp, new DstStats());
        }

        double packetRate = stats.packetCount / 3.0;
        double newFlowRate = stats.newFlowCount / 3.0;
        int sources = stats.uniqueSources.size();

        int severity = 0;
        String reason = "Normal";

        // Volumetric attack heuristic: high new flow rate with many unique sources (e.g., spoofed SYN flood)
        // or extremely high packet rate.
        if (newFlowRate > 1000 && sources > 500) {
            severity = 2;
            reason = "High distributed new flow rate (possible spoofed flood)";
        } else if (newFlowRate > 1000) {
            severity = 2;
            reason = "High new flow rate (single-source or focused flood)";
        } else if (newFlowRate > 500) {
            severity = 1;
            reason = "Elevated new flow rate";
        }

        return new DestinationThreatAssessment(dstIp, severity, packetRate, newFlowRate, sources, reason);
    }
}

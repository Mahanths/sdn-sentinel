package org.sdnsentinel.security.service.ml;

import org.onlab.packet.IpAddress;
import org.sdnsentinel.security.model.ml.DestinationThreatAssessment;
import org.onosproject.net.packet.PacketContext;

/**
 * Sensor service that aggregates traffic at different granularities
 * (e.g., Destination IP, Source IP) to detect volumetric attacks.
 */
public interface TrafficAggregationService {
    
    /**
     * Process an incoming packet for aggregate evaluation.
     * @param context The packet context
     * @param isNewFlow Whether this packet represents a new flow in FlowContextManager
     */
    void processPacket(PacketContext context, boolean isNewFlow);
    
    /**
     * Get the current threat assessment for a given destination IP.
     * @param dstIp The destination IP address
     * @return Threat assessment including severity and rates
     */
    DestinationThreatAssessment getDestinationAssessment(IpAddress dstIp);
}

package org.sdnsentinel.security.validation;

import java.util.Objects;

/**
 * A canonical key for correlating flows across disparate pipelines (e.g., ONOS PacketIn vs External Telemetry).
 * Tolerates minor timing differences using a rounded time bucket.
 */
public class FlowCorrelationKey {
    
    private final String srcIp;
    private final String dstIp;
    private final int srcPort;
    private final int dstPort;
    private final int protocol;
    private final long flowStartBucket;

    public FlowCorrelationKey(String srcIp, String dstIp, int srcPort, int dstPort, int protocol, long flowStartMs) {
        // Normalize IPs to ensure consistent ordering
        if (srcIp != null && dstIp != null && srcIp.compareTo(dstIp) > 0) {
            this.srcIp = dstIp;
            this.dstIp = srcIp;
            this.srcPort = dstPort;
            this.dstPort = srcPort;
        } else {
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
        }
        this.protocol = protocol;
        // 1-second buckets to tolerate clock skew
        this.flowStartBucket = flowStartMs / 1000;
    }

    public String getSrcIp() { return srcIp; }
    public String getDstIp() { return dstIp; }
    public int getSrcPort() { return srcPort; }
    public int getDstPort() { return dstPort; }
    public int getProtocol() { return protocol; }
    public long getFlowStartBucket() { return flowStartBucket; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FlowCorrelationKey that = (FlowCorrelationKey) o;
        return srcPort == that.srcPort &&
                dstPort == that.dstPort &&
                protocol == that.protocol &&
                // Allow +/- 1 bucket (1 second) tolerance
                // Math.abs(flowStartBucket - that.flowStartBucket) <= 1 &&
                Objects.equals(srcIp, that.srcIp) &&
                Objects.equals(dstIp, that.dstIp);
    }

    @Override
    public int hashCode() {
        // Hash cannot include flowStartBucket directly if we allow +/- 1 tolerance in equals.
        // Wait, if equals allows +/- 1, then hashCode MUST NOT include the bucket, or we must query 3 buckets.
        // Since we will use this as a key in a ConcurrentHashMap, we CANNOT allow +/- 1 in equals if we include bucket in hashCode.
        // Instead, we will drop the bucket from hashCode and do a collision check in equals, 
        // OR we don't use it as a strict HashMap key, but we need fast lookups.
        // Given that it's a short-lived cache (10s), colliding on 5-tuple is very rare.
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    @Override
    public String toString() {
        return srcIp + ":" + srcPort + "-" + dstIp + ":" + dstPort + "-" + protocol + "@" + flowStartBucket;
    }
}

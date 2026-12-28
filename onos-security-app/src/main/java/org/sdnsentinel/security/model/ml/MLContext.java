package org.sdnsentinel.security.model.ml;

import org.onlab.packet.MacAddress;
import org.onlab.packet.VlanId;
import org.onosproject.net.DeviceId;
import org.onosproject.net.HostId;

import java.time.Instant;

/**
 * Contextual wrapper for ML features, including routing metadata.
 * Completely decouples the inference pipeline from ONOS REST/Enforcement APIs.
 */
public class MLContext {
    private final HostId hostId;
    private final DeviceId deviceId;
    private final MacAddress mac;
    private final VlanId vlan;
    private final Instant timestamp;
    private final FlowFeatureVector featureVector;

    public MLContext(HostId hostId, DeviceId deviceId, MacAddress mac, VlanId vlan, Instant timestamp, FlowFeatureVector featureVector) {
        this.hostId = hostId;
        this.deviceId = deviceId;
        this.mac = mac;
        this.vlan = vlan;
        this.timestamp = timestamp;
        this.featureVector = featureVector;
    }

    public HostId getHostId() {
        return hostId;
    }

    public DeviceId getDeviceId() {
        return deviceId;
    }

    public MacAddress getMac() {
        return mac;
    }

    public VlanId getVlan() {
        return vlan;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public FlowFeatureVector getFeatureVector() {
        return featureVector;
    }
}

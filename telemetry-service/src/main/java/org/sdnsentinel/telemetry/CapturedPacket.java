package org.sdnsentinel.telemetry;

import org.pcap4j.packet.Packet;

public class CapturedPacket {
    private final Packet packet;
    private final long captureTimestampMs;

    public CapturedPacket(Packet packet, long captureTimestampMs) {
        this.packet = packet;
        this.captureTimestampMs = captureTimestampMs;
    }

    public Packet getPacket() {
        return packet;
    }

    public long getCaptureTimestampMs() {
        return captureTimestampMs;
    }
}

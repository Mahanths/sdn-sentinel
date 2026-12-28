package org.sdnsentinel.telemetry;

import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

public class VolumetricAssembler implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(VolumetricAssembler.class);
    private static final int MAX_ACTIVE_KEYS = 5000;
    
    private final BlockingQueue<CapturedPacket> queue;
    private final ConcurrentHashMap<String, VolumetricWindow> activeWindows = new ConcurrentHashMap<>();
    private final String ingestUrl;
    private final String apiKey;
    private final boolean isOfflineReplay;
    
    private volatile boolean running = true;
    private long currentWindowStartMs = -1;
    
    private final AtomicLong aggregationKeysDropped = new AtomicLong(0);
    private final AtomicLong volumetricPacketDrops;
    
    public VolumetricAssembler(BlockingQueue<CapturedPacket> queue, AtomicLong volumetricPacketDrops, String ingestUrl, String apiKey, boolean isOfflineReplay) {
        this.queue = queue;
        this.volumetricPacketDrops = volumetricPacketDrops;
        this.ingestUrl = ingestUrl;
        this.apiKey = apiKey;
        this.isOfflineReplay = isOfflineReplay;
    }
    
    @Override
    public void run() {
        log.info("VolumetricAssembler started. Ingest URL: {}", ingestUrl);
        while (running) {
            try {
                CapturedPacket cp = queue.take();
                long pktTime = cp.getCaptureTimestampMs();
                
                // Align to second boundaries
                long alignedTime = (pktTime / 1000) * 1000;
                
                if (currentWindowStartMs == -1) {
                    currentWindowStartMs = alignedTime;
                }
                
                // If packet time crosses into a new second window
                if (alignedTime > currentWindowStartMs) {
                    flushWindows(currentWindowStartMs);
                    activeWindows.clear();
                    currentWindowStartMs = alignedTime;
                }
                
                processPacket(cp.getPacket(), currentWindowStartMs, pktTime);
                
            } catch (InterruptedException e) {
                if (running) {
                    log.warn("VolumetricAssembler interrupted", e);
                }
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                log.error("Error processing volumetric packet", e);
            }
        }
    }
    
    private void processPacket(Packet packet, long windowStart, long captureTime) {
        if (!packet.contains(IpV4Packet.class)) return;
        
        IpV4Packet ipV4Packet = packet.get(IpV4Packet.class);
        String srcIp = ipV4Packet.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ipV4Packet.getHeader().getDstAddr().getHostAddress();
        long length = packet.length();
        
        boolean isSyn = false;
        boolean isAck = false;
        int dstPort = -1;
        
        int protocol = -1;
        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcpPacket = packet.get(TcpPacket.class);
            isSyn = tcpPacket.getHeader().getSyn();
            isAck = tcpPacket.getHeader().getAck();
            dstPort = tcpPacket.getHeader().getDstPort().valueAsInt();
            protocol = 6;
        } else if (packet.contains(UdpPacket.class)) {
            UdpPacket udpPacket = packet.get(UdpPacket.class);
            dstPort = udpPacket.getHeader().getDstPort().valueAsInt();
            protocol = 17;
        }
        
        updateWindow(dstIp, windowStart, length, isSyn, isAck, srcIp, dstPort, protocol);
        // We could also do service specific: dstIp + ":" + protocol + ":" + dstPort
        // but the plan says "victims array" with unique destination ports. We'll stick to dstIp for now to limit keys.
    }
    
    private void updateWindow(String key, long windowStart, long length, boolean isSyn, boolean isAck, String srcIp, int dstPort, int protocol) {
        VolumetricWindow window = activeWindows.get(key);
        if (window == null) {
            if (activeWindows.size() >= MAX_ACTIVE_KEYS) {
                aggregationKeysDropped.incrementAndGet();
                return; // Drop this key, keep processing existing
            }
            window = new VolumetricWindow(key, windowStart);
            activeWindows.put(key, window);
        }
        window.addPacket(length, isSyn, isAck, srcIp, dstPort, protocol);
    }
    
    private void flushWindows(long windowStartMs) {
        if (activeWindows.isEmpty()) return;
        
        long processingLagMs = System.currentTimeMillis() - windowStartMs;
        long currentQueueDepth = queue.size();
        long currentPacketDrops = volumetricPacketDrops.get();
        long currentKeyDrops = aggregationKeysDropped.get();
        
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"schema_version\": 1,\n");
        json.append("  \"timestamp_ms\": ").append(windowStartMs).append(",\n");
        json.append("  \"window_ms\": 1000,\n");
        json.append("  \"source\": \"telemetry-service\",\n");
        json.append("  \"telemetry\": {\n");
        json.append("    \"queue_depth\": ").append(currentQueueDepth).append(",\n");
        json.append("    \"volumetric_packet_drops\": ").append(currentPacketDrops).append(",\n");
        json.append("    \"aggregation_keys_dropped\": ").append(currentKeyDrops).append(",\n");
        json.append("    \"processing_lag_ms\": ").append(processingLagMs).append(",\n");
        json.append("    \"processing_lag_valid\": ").append(!isOfflineReplay).append(",\n");
        json.append("    \"timestamp_mode\": \"").append(isOfflineReplay ? "OFFLINE_REPLAY" : "LIVE_CAPTURE").append("\"\n");
        json.append("  },\n");
        json.append("  \"victims\": [\n");
        
        List<VolumetricWindow> windows = new ArrayList<>(activeWindows.values());
        for (int i = 0; i < windows.size(); i++) {
            VolumetricWindow w = windows.get(i);
            json.append("    {\n");
            json.append("      \"dst_ip\": \"").append(w.getDstIp()).append("\",\n");
            json.append("      \"packets_per_sec\": ").append(w.getPacketCount()).append(",\n");
            json.append("      \"bytes_per_sec\": ").append(w.getByteCount()).append(",\n");
            json.append("      \"syn_per_sec\": ").append(w.getSynCount()).append(",\n");
            json.append("      \"ack_per_sec\": ").append(w.getAckCount()).append(",\n");
            json.append("      \"unique_src_ips\": ").append(w.getUniqueSourceCount()).append(",\n");
            json.append("      \"unique_src_ips_capped\": ").append(w.isUniqueSourceIpsCapped()).append(",\n");
            json.append("      \"unique_dst_ports\": ").append(w.getUniqueDestinationPortCount()).append(",\n");
            json.append("      \"unique_dst_ports_capped\": ").append(w.isUniqueDestinationPortsCapped()).append(",\n");
            json.append("      \"tcp_packets_per_sec\": ").append(w.getTcpPacketCount()).append(",\n");
            json.append("      \"tcp_bytes_per_sec\": ").append(w.getTcpByteCount()).append(",\n");
            json.append("      \"udp_packets_per_sec\": ").append(w.getUdpPacketCount()).append(",\n");
            json.append("      \"udp_bytes_per_sec\": ").append(w.getUdpByteCount()).append("\n");
            json.append("    }");
            if (i < windows.size() - 1) json.append(",");
            json.append("\n");
        }
        
        json.append("  ]\n");
        json.append("}\n");
        
        sendToApi(json.toString());
    }
    
    private void sendToApi(String jsonPayload) {
        if (ingestUrl == null || ingestUrl.isEmpty()) return;
        
        try {
            URL url = new URL(ingestUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            if (apiKey != null && !apiKey.isEmpty()) {
                conn.setRequestProperty("x-api-key", apiKey);
            }
            conn.setDoOutput(true);
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(2000);
            
            try (OutputStream os = conn.getOutputStream()) {
                byte[] input = jsonPayload.getBytes(StandardCharsets.UTF_8);
                os.write(input, 0, input.length);
            }
            
            int responseCode = conn.getResponseCode();
            if (responseCode >= 400) {
                log.warn("Volumetric API returned status {}: {}", responseCode, ingestUrl);
            }
            conn.disconnect();
        } catch (Exception e) {
            log.warn("Failed to send volumetric data to API: {}", e.getMessage());
        }
    }
    
    public void stop() {
        running = false;
        if (currentWindowStartMs != -1 && !activeWindows.isEmpty()) {
            flushWindows(currentWindowStartMs);
            activeWindows.clear();
        }
    }
}

package org.sdnsentinel.telemetry;

import org.pcap4j.core.BpfProgram.BpfCompileMode;
import org.pcap4j.core.PacketListener;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

public class CaptureManager {
    private static final Logger log = LoggerFactory.getLogger(CaptureManager.class);
    
    private final TelemetryConfig config;
    private final FlowAssembler flowAssembler;
    private PcapHandle handle;

    private final BlockingQueue<CapturedPacket> volumetricQueue = new ArrayBlockingQueue<>(4096);
    private final AtomicLong volumetricPacketDrops = new AtomicLong(0);
    private final ExecutorService volumetricExecutor = Executors.newSingleThreadExecutor();
    private final VolumetricAssembler volumetricAssembler;

    public CaptureManager(TelemetryConfig config, FlowAssembler flowAssembler) {
        this.config = config;
        this.flowAssembler = flowAssembler;
        boolean isOfflineReplay = config.getPcapFile() != null;
        this.volumetricAssembler = new VolumetricAssembler(volumetricQueue, volumetricPacketDrops, "http://127.0.0.1:5001/volumetric/ingest", "test-key-123", isOfflineReplay);
    }

    public void start() {
        try {
            if (config.getPcapFile() != null) {
                log.info("Starting offline capture from file: {}", config.getPcapFile());
                handle = Pcaps.openOffline(config.getPcapFile());
            } else {
                log.info("Starting live capture on interface: {}", config.getCaptureInterface());
                PcapNetworkInterface nif = Pcaps.getDevByName(config.getCaptureInterface());
                if (nif == null) {
                    throw new RuntimeException("Interface " + config.getCaptureInterface() + " not found!");
                }
                
                int snapLen = 65536;
                int timeout = 10;
                handle = nif.openLive(snapLen, PromiscuousMode.PROMISCUOUS, timeout);
            }
            
            // Set a filter to drop noise before it enters Java space
            handle.setFilter(config.getCaptureFilter(), BpfCompileMode.OPTIMIZE);
            
            volumetricExecutor.submit(volumetricAssembler);
            
            PacketListener listener = new PacketListener() {
                @Override
                public void gotPacket(Packet packet) {
                    long timestampMs = handle.getTimestamp().getTime();
                    flowAssembler.processPacket(packet, timestampMs);
                    
                    CapturedPacket cp = new CapturedPacket(packet, timestampMs);
                    if (!volumetricQueue.offer(cp)) {
                        volumetricPacketDrops.incrementAndGet();
                    }
                }
            };
            
            log.info("Capture started.");
            handle.loop(-1, listener);
            log.info("Capture loop finished.");
            
            if (config.getPcapFile() != null) {
                log.info("Offline capture complete. Exiting...");
                System.exit(0);
            }
            
        } catch (Exception e) {
            log.error("CaptureManager failed!", e);
        } finally {
            if (handle != null && handle.isOpen()) {
                handle.close();
                log.info("CaptureHandle closed.");
            }
        }
    }

    public void stop() {
        if (handle != null && handle.isOpen()) {
            try {
                log.info("Breaking capture loop...");
                handle.breakLoop();
            } catch (org.pcap4j.core.NotOpenException e) {
                log.warn("CaptureHandle already closed.");
            }
            volumetricAssembler.stop();
            volumetricExecutor.shutdownNow();
        log.info("Total Volumetric Packets Dropped: {}", volumetricPacketDrops.get());
        }
    }
}

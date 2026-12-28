package org.sdnsentinel.security.impl.ml;

import org.onlab.packet.Ethernet;
import org.onlab.packet.IPv4;
import org.onlab.packet.TCP;
import org.onlab.packet.UDP;
import org.onosproject.net.packet.PacketContext;
import org.onosproject.net.packet.PacketProcessor;
import org.onosproject.net.packet.PacketService;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.onosproject.cfg.ComponentConfigService;
import org.onlab.packet.IpAddress;
import org.sdnsentinel.security.service.ml.FlowContextService;
import org.sdnsentinel.security.service.ml.TrafficAggregationService;
import org.sdnsentinel.security.service.MetricsService;

/**
 * Adaptive PacketProcessor for ML Telemetry.
 * Uses a Worker Queue to extract ML features without blocking ONOS IO threads.
 */
@Component(
    immediate = true,
    property = {
        "workerThreads:Integer=4",
        "telemetryDebugEnabled:Boolean=false"
    }
)
public class MLPacketProcessorImpl implements PacketProcessor {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected PacketService packetService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ComponentConfigService cfgService;
    
    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowContextService flowContextService;
    
    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected TrafficAggregationService trafficAggregationService;
    
    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MetricsService metricsService;
    
    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.sdnsentinel.security.service.ml.FlowStateMachineService flowStateMachineService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.onosproject.core.CoreService coreService;

    // Asynchronous Worker Queues (Consistent Hashing for strict packet ordering)
    private LinkedBlockingQueue<PacketContext>[] workerQueues;
    private ExecutorService workerPool;
    private boolean isRunning = false;
    private int workerThreads = 16; // Increased to 16 temporarily to handle port scans without queue saturation
    private org.onosproject.core.ApplicationId appId;
    private boolean telemetryDebugEnabled = false;

    @Activate
    protected void activate() {
        log.info("Activating MLPacketProcessorImpl (Adaptive Telemetry Pipeline)...");
        
        appId = coreService.registerApplication("org.sdnsentinel.security");
        cfgService.registerProperties(getClass());
        isRunning = true;
        workerPool = Executors.newFixedThreadPool(workerThreads);
        
        // Initialize distinct queues for Consistent Hashing
        @SuppressWarnings("unchecked")
        LinkedBlockingQueue<PacketContext>[] temp = new LinkedBlockingQueue[workerThreads];
        workerQueues = temp;
        for (int i = 0; i < workerThreads; i++) {
            workerQueues[i] = new LinkedBlockingQueue<>(10000); // 10k capacity per thread
            final int threadIndex = i;
            workerPool.submit(() -> processQueue(threadIndex));
        }
        
        log.info("Registering packet processor with priority 3");
        packetService.addProcessor(this, PacketProcessor.director(3));
        log.info("Packet processor registered successfully");
        
        // Request IPv4 packets explicitly
        log.info("Requesting IPv4 packets via PacketService");
        org.onosproject.net.flow.TrafficSelector ipv4Selector = org.onosproject.net.flow.DefaultTrafficSelector.builder()
                .matchEthType(Ethernet.TYPE_IPV4)
                .build();
        packetService.requestPackets(ipv4Selector, org.onosproject.net.packet.PacketPriority.REACTIVE, appId);
        log.info("IPv4 packet request installed for appId: {}", appId.name());
        
        log.info("MLPacketProcessorImpl activated with {} worker threads.", workerThreads);
    }

    @org.osgi.service.component.annotations.Modified
    public void modified(org.osgi.service.component.ComponentContext context) {
        if (context != null && context.getProperties() != null) {
            Object debugEnabled = context.getProperties().get("telemetryDebugEnabled");
            if (debugEnabled != null) {
                telemetryDebugEnabled = Boolean.parseBoolean(debugEnabled.toString());
            }
        }
        log.info("MLPacketProcessorImpl configuration modified. telemetryDebugEnabled={}", telemetryDebugEnabled);
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating MLPacketProcessorImpl...");
        cfgService.unregisterProperties(getClass(), false);
        isRunning = false;
        
        if (appId != null) {
            org.onosproject.net.flow.TrafficSelector ipv4Selector = org.onosproject.net.flow.DefaultTrafficSelector.builder()
                    .matchEthType(Ethernet.TYPE_IPV4)
                    .build();
            packetService.cancelPackets(ipv4Selector, org.onosproject.net.packet.PacketPriority.REACTIVE, appId);
        }
        
        packetService.removeProcessor(this);
        if (workerPool != null) {
            workerPool.shutdownNow();
        }
        if (workerQueues != null) {
            for (LinkedBlockingQueue<PacketContext> q : workerQueues) {
                q.clear();
            }
        }
        log.info("MLPacketProcessorImpl deactivated.");
    }

    @Override
    public void process(PacketContext context) {
        metricsService.incrementCounter("packet.processor.received");
        
        Ethernet eth = context.inPacket().parsed();
        if (eth == null || eth.getEtherType() != Ethernet.TYPE_IPV4) {
            return;
        }

        IPv4 ipv4 = (IPv4) eth.getPayload();
        byte protocol = ipv4.getProtocol();
        
        // Only accept TCP, UDP, or ICMP
        if (protocol != IPv4.PROTOCOL_TCP && protocol != IPv4.PROTOCOL_UDP && protocol != IPv4.PROTOCOL_ICMP) {
            return;
        }
        
        // Temporarily log that we have received a valid packet
        log.debug("MLPacketProcessor received valid IPv4 packet (Protocol: {})", protocol);

        int srcPort = 0;
        int dstPort = 0;
        if (protocol == IPv4.PROTOCOL_TCP) {
            TCP tcp = (TCP) ipv4.getPayload();
            srcPort = tcp.getSourcePort();
            dstPort = tcp.getDestinationPort();
        } else if (protocol == IPv4.PROTOCOL_UDP) {
            UDP udp = (UDP) ipv4.getPayload();
            srcPort = udp.getSourcePort();
            dstPort = udp.getDestinationPort();
        } else if (protocol == IPv4.PROTOCOL_ICMP) {
            srcPort = 0;
            dstPort = 0;
        }

        // Generate Canonical FlowKey in the fast path to ensure perfect flow-based load balancing
        IpAddress srcIp = IpAddress.valueOf(ipv4.getSourceAddress());
        IpAddress dstIp = IpAddress.valueOf(ipv4.getDestinationAddress());
        
        int ipCompare = srcIp.compareTo(dstIp);
        String ip1, ip2;
        int port1, port2;
        
        if (ipCompare < 0 || (ipCompare == 0 && srcPort < dstPort)) {
            ip1 = srcIp.toString();
            ip2 = dstIp.toString();
            port1 = srcPort;
            port2 = dstPort;
        } else {
            ip1 = dstIp.toString();
            ip2 = srcIp.toString();
            port1 = dstPort;
            port2 = srcPort;
        }
        String flowKey = ip1 + ":" + port1 + "-" + ip2 + ":" + port2 + "-" + protocol;

        // Hash the full canonical key for optimal queue distribution
        int hash = flowKey.hashCode();
        int targetQueue = Math.abs(hash % workerThreads);
        
        boolean success = workerQueues[targetQueue].offer(context);
        if (!success) {
            metricsService.incrementCounter("packet.processor.dropped");
            log.warn("Queue {} SATURATION. Dropping PacketIn for flow: {}", targetQueue, flowKey);
        } else {
            // Track queue depth via metrics occasionally or directly inside a monitor
            log.trace("Worker THREAD {} assigned for {}", targetQueue, flowKey);
        }
    }

    private void processQueue(int queueIndex) {
        LinkedBlockingQueue<PacketContext> queue = workerQueues[queueIndex];
        while (isRunning) {
            try {
                PacketContext context = queue.take(); // Blocks until a packet is available
                handlePacket(context);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                log.error("Error processing packet in ML worker thread {}", queueIndex, e);
            }
        }
    }

    private void handlePacket(PacketContext context) {
        Ethernet eth = context.inPacket().parsed();
        if (eth == null || eth.getEtherType() != Ethernet.TYPE_IPV4) {
            return;
        }

        IPv4 ipv4 = (IPv4) eth.getPayload();
        byte protocol = ipv4.getProtocol();
        
        if (protocol != IPv4.PROTOCOL_TCP && protocol != IPv4.PROTOCOL_UDP && protocol != IPv4.PROTOCOL_ICMP) {
            return;
        }

        int srcPort = 0;
        int dstPort = 0;
        boolean psh = false;
        boolean urg = false;
        boolean fin = false;
        boolean rst = false;
        boolean syn = false;
        int ipHeaderLength = (ipv4.getHeaderLength() > 0) ? ipv4.getHeaderLength() * 4 : 20;
        int l4HeaderLength = 0;
        
        if (protocol == IPv4.PROTOCOL_TCP) {
            TCP tcp = (TCP) ipv4.getPayload();
            srcPort = tcp.getSourcePort();
            dstPort = tcp.getDestinationPort();
            l4HeaderLength = tcp.getDataOffset() * 4; // L4 Header only
            // Extract flags
            short flags = tcp.getFlags();
            psh = (flags & 0x08) != 0;
            urg = (flags & 0x20) != 0;
            fin = (flags & 0x01) != 0;
            syn = (flags & 0x02) != 0;
            rst = (flags & 0x04) != 0;
        } else if (protocol == IPv4.PROTOCOL_UDP) {
            UDP udp = (UDP) ipv4.getPayload();
            srcPort = udp.getSourcePort();
            dstPort = udp.getDestinationPort();
            l4HeaderLength = 8; // UDP Header
        } else if (protocol == IPv4.PROTOCOL_ICMP) {
            srcPort = 0;
            dstPort = 0;
            l4HeaderLength = 8; // ICMP Header
        }

        // Determine Canonical FlowKey
        IpAddress srcIp = IpAddress.valueOf(ipv4.getSourceAddress());
        IpAddress dstIp = IpAddress.valueOf(ipv4.getDestinationAddress());
        int ipCompare = srcIp.compareTo(dstIp);
        String ip1, ip2;
        int port1, port2;
        
        if (ipCompare < 0 || (ipCompare == 0 && srcPort < dstPort)) {
            ip1 = srcIp.toString();
            ip2 = dstIp.toString();
            port1 = srcPort;
            port2 = dstPort;
        } else {
            ip1 = dstIp.toString();
            ip2 = srcIp.toString();
            port1 = dstPort;
            port2 = srcPort;
        }
        String flowKey = ip1 + ":" + port1 + "-" + ip2 + ":" + port2 + "-" + protocol;

        // [INSTRUMENTATION] Log the PacketIn event
        if (telemetryDebugEnabled) {
            log.info("[INSTRUMENTATION] PacketIn Received | Proto: {} | Src: {}:{} | Dst: {}:{} | SYN: {} | FIN: {} | RST: {}",
                     protocol, srcIp, srcPort, dstIp, dstPort, syn, fin, rst);
        }

        long timestamp = context.time(); // Real ONOS Packet timestamp (Note: Subject to controller I/O Jitter)
        
        // Packet Length: CICFlowMeter uses L4 payload length (or 0 if no payload).
        // It does not include Ethernet padding, unlike raw wire capture.
        int packetLength = Math.max(0, ipv4.getTotalLength() - ipHeaderLength - l4HeaderLength);

        // Get or Create Context via Centralized FlowContextService
        // We pass srcIp as the potential initiator. The FlowContextService will lock it on creation.
        boolean existed = (flowContextService.getContext(flowKey) != null);
        FlowContext contextFlow = flowContextService.getOrCreateContext(
            flowKey, srcIp.toString(), eth.getSourceMAC(), eth.getDestinationMAC(), timestamp
        );
        
        if (contextFlow != null && contextFlow.getAccumulator() != null) {
            contextFlow.getAccumulator().telemetryDebugEnabled = this.telemetryDebugEnabled;
        }

        if (telemetryDebugEnabled) {
            if (!existed) {
                log.info("[INSTRUMENTATION] FlowContext CREATED | FlowKey: {}", flowKey);
            } else {
                log.info("[INSTRUMENTATION] FlowContext REUSED | FlowKey: {}", flowKey);
            }
        }
        
        // Asynchronously process in TrafficAggregationService (Sensor)
        boolean isNewFlow = (!existed);
        trafficAggregationService.processPacket(context, isNewFlow);
        
        // Let Gatekeeper check for volumetric attack and block immediately
        if (contextFlow != null) {
            org.sdnsentinel.security.model.ml.EvaluationResult result = 
                flowStateMachineService.evaluateVolumetricThreat(contextFlow);
            if (result != null && result.isSuccess() && 
                result.getResultingState() == org.sdnsentinel.security.model.ml.FlowContext.FlowState.BLOCKED) {
                return; // Packet handled and blocked, do not continue processing
            }
        }

        if (contextFlow != null) {
            org.onosproject.net.DeviceId currentDevice = context.inPacket().receivedFrom().deviceId();
            
            // Check if current srcIp matches the initiator IP to definitively know direction
            boolean isForward = srcIp.toString().equals(contextFlow.getInitiatorIp());
            
            // Deduplicate multi-switch PacketIns
            if (isForward) {
                if (contextFlow.getFwdEdgeDevice() == null) {
                    contextFlow.setFwdEdgeDevice(currentDevice);
                } else if (!contextFlow.getFwdEdgeDevice().equals(currentDevice)) {
                    log.trace("Dropping duplicate FWD PacketIn from intermediate switch {}", currentDevice);
                    return;
                }
            } else {
                if (contextFlow.getBwdEdgeDevice() == null) {
                    contextFlow.setBwdEdgeDevice(currentDevice);
                } else if (!contextFlow.getBwdEdgeDevice().equals(currentDevice)) {
                    log.trace("Dropping duplicate BWD PacketIn from intermediate switch {}", currentDevice);
                    return;
                }
            }
            
            flowContextService.updateActivity(contextFlow, timestamp);
            
            // Note: CICFlowMeter strictly accumulates L4 header length for 'Fwd Header Len'
            contextFlow.getAccumulator().recordPacket(isForward, packetLength, timestamp, l4HeaderLength, psh, urg);
            
            boolean isTerminal = fin || rst;
            
            if (flowContextService.shouldEvaluate(contextFlow, isTerminal)) {
                if (flowContextService.acquireEvaluation(contextFlow)) {
                    flowContextService.delegateEvaluation(contextFlow);
                }
            }
        }
    }
}

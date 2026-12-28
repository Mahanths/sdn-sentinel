package org.sdnsentinel.telemetry;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc1349Tos;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.util.MacAddress;

import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class VolumetricAssemblerTest {

    private HttpServer startMockServer(List<String> payloads) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/volumetric/ingest", exchange -> {
            InputStream is = exchange.getRequestBody();
            String body = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            payloads.add(body);
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().close();
        });
        server.start();
        return server;
    }

    private Packet createDummyTcpPacket(String srcIp, String dstIp, int srcPort, int dstPort) throws Exception {
        UnknownPacket.Builder unknownb = new UnknownPacket.Builder();
        unknownb.rawData(new byte[10]);

        TcpPacket.Builder tcpb = new TcpPacket.Builder();
        tcpb.dstPort(TcpPort.getInstance((short) dstPort))
            .srcPort(TcpPort.getInstance((short) srcPort))
            .syn(true)
            .ack(false)
            .sequenceNumber(100)
            .acknowledgmentNumber(200)
            .window((short) 1000)
            .payloadBuilder(unknownb)
            .srcAddr((Inet4Address) InetAddress.getByName(srcIp))
            .dstAddr((Inet4Address) InetAddress.getByName(dstIp))
            .correctChecksumAtBuild(true)
            .correctLengthAtBuild(true);

        IpV4Packet.Builder ipv4b = new IpV4Packet.Builder();
        ipv4b.version(IpVersion.IPV4)
             .tos(IpV4Rfc1349Tos.newInstance((byte) 0))
             .identification((short) 100)
             .ttl((byte) 100)
             .protocol(IpNumber.TCP)
             .srcAddr((Inet4Address) InetAddress.getByName(srcIp))
             .dstAddr((Inet4Address) InetAddress.getByName(dstIp))
             .payloadBuilder(tcpb)
             .correctChecksumAtBuild(true)
             .correctLengthAtBuild(true);

        return ipv4b.build();
    }

    @Test
    public void testPartialWindowFlushOnStop() throws Exception {
        List<String> receivedPayloads = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = startMockServer(receivedPayloads);
        String serverUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/volumetric/ingest";

        ArrayBlockingQueue<CapturedPacket> queue = new ArrayBlockingQueue<>(10);
        AtomicLong drops = new AtomicLong(0);
        VolumetricAssembler assembler = new VolumetricAssembler(queue, drops, serverUrl, "key", false);
        
        Thread worker = new Thread(assembler);
        worker.start();

        // Send a packet at exactly 1000ms
        queue.put(new CapturedPacket(createDummyTcpPacket("10.0.0.1", "10.0.0.2", 1234, 80), 1000));
        
        // Wait a bit to ensure worker processes it
        Thread.sleep(500);
        
        // Stop the assembler
        assembler.stop();
        worker.interrupt(); // Usually done by ExecutorService
        worker.join(1000);

        server.stop(0);

        // We expect exactly ONE payload received (the partial window)
        assertEquals(1, receivedPayloads.size(), "Should have flushed partial window on stop");
        assertTrue(receivedPayloads.get(0).contains("\"packets_per_sec\": 1"), "Payload should contain 1 packet");
        assertTrue(receivedPayloads.get(0).contains("\"dst_ip\": \"10.0.0.2\""), "Payload should contain correct dst IP");
    }

    @Test
    public void testCompletedWindowNotDuplicatedOnStop() throws Exception {
        List<String> receivedPayloads = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = startMockServer(receivedPayloads);
        String serverUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/volumetric/ingest";

        ArrayBlockingQueue<CapturedPacket> queue = new ArrayBlockingQueue<>(10);
        AtomicLong drops = new AtomicLong(0);
        VolumetricAssembler assembler = new VolumetricAssembler(queue, drops, serverUrl, "key", false);
        
        Thread worker = new Thread(assembler);
        worker.start();

        // Send a packet at 1000ms (Window 1000)
        queue.put(new CapturedPacket(createDummyTcpPacket("10.0.0.1", "10.0.0.2", 1234, 80), 1000));
        
        // Send a packet at 2000ms (Window 2000) - this forces Window 1000 to flush
        queue.put(new CapturedPacket(createDummyTcpPacket("10.0.0.1", "10.0.0.2", 1234, 80), 2000));
        
        // Wait for worker
        Thread.sleep(500);
        
        // Stop the assembler - this should flush Window 2000
        assembler.stop();
        worker.interrupt();
        worker.join(1000);

        server.stop(0);

        // We expect exactly TWO payloads: Window 1000 and Window 2000
        assertEquals(2, receivedPayloads.size(), "Should have flushed exactly twice (one natural, one on stop)");
        
        // Check timestamps in payloads
        assertTrue(receivedPayloads.get(0).contains("\"timestamp_ms\": 1000"));
        assertTrue(receivedPayloads.get(1).contains("\"timestamp_ms\": 2000"));
    }
}

package org.sdnsentinel.telemetry;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.sdnsentinel.ml.FlowAccumulator;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class BatchMLEngineTest {

    private HttpServer server;
    private TelemetryConfig config;
    private TelemetryMetrics metrics;
    private MLEngine mlEngine;
    private MockPredictionPublisher publisher;
    private ObjectMapper mapper = new ObjectMapper();

    private List<JsonNode> receivedBatches = new CopyOnWriteArrayList<>();

    private class MockPredictionPublisher extends PredictionPublisher {
        public List<PredictionRequest> published = new CopyOnWriteArrayList<>();

        public MockPredictionPublisher(TelemetryConfig config, TelemetryMetrics metrics) {
            super(config, metrics);
        }

        @Override
        public boolean publish(PredictionRequest prediction) {
            published.add(prediction);
            return true;
        }
    }

    @BeforeEach
    public void setup() throws Exception {
        receivedBatches.clear();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 5001), 0);
        server.createContext("/batch_predict", new HttpHandler() {
            @Override
            public void handle(HttpExchange exchange) throws IOException {
                if ("POST".equals(exchange.getRequestMethod())) {
                    InputStream is = exchange.getRequestBody();
                    JsonNode request = mapper.readTree(is);
                    receivedBatches.add(request);

                    ObjectNode response = mapper.createObjectNode();
                    ArrayNode predictions = response.putArray("predictions");
                    ArrayNode flows = (ArrayNode) request.get("flows");
                    if (flows != null) {
                        for (JsonNode flow : flows) {
                            ObjectNode pred = mapper.createObjectNode();
                            pred.put("flow_id", flow.path("flow_id").asText(""));
                            pred.put("predicted_class", 0);
                            pred.put("prediction", "Normal");
                            pred.put("confidence", 0.99);
                            pred.put("anomaly_score", 0.05);
                            pred.put("outlier", false);
                            predictions.add(pred);
                        }
                    }

                    byte[] respBytes = mapper.writeValueAsBytes(response);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, respBytes.length);
                    OutputStream os = exchange.getResponseBody();
                    os.write(respBytes);
                    os.close();
                } else {
                    exchange.sendResponseHeaders(405, -1);
                }
            }
        });
        server.setExecutor(null);
        server.start();

        config = new TelemetryConfig();
        // We will enable shadow mode so PredictionPublisher doesn't actually post to ONOS
        // Wait, MockPredictionPublisher overrides publish() so it doesn't matter.
        metrics = new TelemetryMetrics();
        publisher = new MockPredictionPublisher(config, metrics);
        mlEngine = new MLEngine(config, metrics, publisher);
        mlEngine.setMlUrl("http://127.0.0.1:5001/batch_predict");
    }

    @AfterEach
    public void teardown() {
        mlEngine.shutdown();
        server.stop(0);
    }

    @Test
    public void test150FlowsBatching() throws InterruptedException {
        // We want to test that 150 flows generate at least 2 batches (100 + 50)
        // and that 150 predictions are successfully returned.

        for (int i = 0; i < 150; i++) {
            String flowId = "10.0.0.1-10.0.0.2:80-6-" + i;
            FlowAccumulator flow = new FlowAccumulator(flowId, "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", System.currentTimeMillis());
            // Need at least 2 packets for qualified flow
            flow.recordPacket(true, 100, System.currentTimeMillis(), 20, false, false, 0);
            flow.recordPacket(true, 100, System.currentTimeMillis() + 10, 20, false, false, 0);
            mlEngine.enqueueForEvaluation(flow);
        }

        // Wait for batch processing (500ms max wait for timer, plus processing time)
        Thread.sleep(2000);

        assertEquals(150, metrics.mlBatchFlowsSubmitted.get(), "Should have submitted 150 flows");
        assertEquals(150, metrics.mlBatchFlowsSuccess.get(), "Should have received 150 successful predictions");
        assertEquals(0, metrics.mlBatchFlowsFailed.get(), "Should have 0 failed predictions");

        assertTrue(receivedBatches.size() >= 2, "Should have received at least 2 batches (100 and 50)");
        
        int totalReceived = 0;
        for (JsonNode batch : receivedBatches) {
            totalReceived += batch.path("flows").size();
        }
        assertEquals(150, totalReceived, "Server should have received exactly 150 flows across all batches");
        assertEquals(150, publisher.published.size(), "Publisher should have recorded 150 published predictions");
    }
}

package org.sdnsentinel.telemetry;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.PrintWriter;
import java.io.FileWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.NetworkInterface;

public class TelemetryServiceApp {
    private static final Logger log = LoggerFactory.getLogger(TelemetryServiceApp.class);

    public static void main(String[] args) {
        log.info("Starting Telemetry Service...");
        
        TelemetryConfig config = new TelemetryConfig();
        
        // Basic argument parsing
        for (int i = 0; i < args.length; i++) {
            if ("--pcap".equals(args[i]) && i + 1 < args.length) {
                config.setPcapFile(args[i + 1]);
                i++;
            } else if ("--interface".equals(args[i]) && i + 1 < args.length) {
                config.setCaptureInterface(args[i + 1]);
                i++;
            } else if ("--onos-url".equals(args[i]) && i + 1 < args.length) {
                config.setOnosUrl(args[i + 1]);
                i++;
            } else if ("--csv-out".equals(args[i]) && i + 1 < args.length) {
                config.setCsvOut(args[++i]);
            } else if ("--dump-features".equals(args[i])) {
                config.setDumpFeatures(true);
            } else if ("--minimum-syns".equals(args[i]) && i + 1 < args.length) {
                config.setMinimumSyns(Integer.parseInt(args[++i]));
            } else if ("--shadow-mode".equals(args[i])) {
                config.setShadowMode(true);
            } else if ("--help".equals(args[i])) {
                System.out.println("Usage: --pcap <file> --interface <iface> --onos-url <url> --csv-out <file> --dump-features --shadow-mode");
                System.exit(0);
            }
        }

        // 1. Validate CSV Output
        if (config.getCsvOut() != null) {
            File csvFile = new File(config.getCsvOut());
            try {
                if (csvFile.getParentFile() != null && !csvFile.getParentFile().exists()) {
                    csvFile.getParentFile().mkdirs();
                }
                boolean writeHeader = !csvFile.exists() || csvFile.length() == 0;
                try (PrintWriter writer = new PrintWriter(new FileWriter(csvFile, true))) {
                    if (writeHeader) {
                        if (config.isDumpFeatures()) {
                            org.sdnsentinel.ml.MLInferenceService tmpSvc = new org.sdnsentinel.ml.MLInferenceService();
                            tmpSvc.loadModels();
                            writer.print("Timestamp,FlowID,SourceIP,DestinationIP,SourcePort,DestinationPort,Protocol,Label");
                            for (String feature : tmpSvc.getFeatureNames()) {
                                writer.print("," + feature);
                            }
                            writer.println();
                        } else {
                            writer.println("FlowID,IsolationScore,IsAnomaly,PredictedClass,Confidence,LatencyNs");
                        }
                    }
                    writer.flush();
                }
            } catch (Exception e) {
                log.error("CRITICAL: Failed to write to CSV output path: {}", config.getCsvOut(), e);
                System.exit(1);
            }
        }

        // 2. Validate Capture Interface
        if (config.getPcapFile() == null) {
            try {
                NetworkInterface nif = NetworkInterface.getByName(config.getCaptureInterface());
                if (nif == null) {
                    log.error("CRITICAL: Capture interface '{}' does not exist.", config.getCaptureInterface());
                    System.exit(1);
                }
                if (!nif.isUp()) {
                    log.error("CRITICAL: Capture interface '{}' is DOWN.", config.getCaptureInterface());
                    System.exit(1);
                }
            } catch (Exception e) {
                log.error("CRITICAL: Error validating capture interface '{}'.", config.getCaptureInterface(), e);
                System.exit(1);
            }
        }

        // 3. Validate Python ML Backend (if not dumping features)
        if (!config.isDumpFeatures()) {
            try {
                URL url = new URL("http://localhost:5001/health");
                HttpURLConnection con = (HttpURLConnection) url.openConnection();
                con.setRequestMethod("GET");
                con.setConnectTimeout(2000);
                con.setReadTimeout(2000);
                int status = con.getResponseCode();
                if (status != 200) {
                    log.error("CRITICAL: Python ML Backend returned status {}. Expected 200.", status);
                    System.exit(1);
                }
                
                try (java.io.BufferedReader in = new java.io.BufferedReader(new java.io.InputStreamReader(con.getInputStream()))) {
                    String inputLine;
                    StringBuilder response = new StringBuilder();
                    while ((inputLine = in.readLine()) != null) {
                        response.append(inputLine);
                    }
                    
                    String json = response.toString();
                    com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
                    com.fasterxml.jackson.databind.JsonNode root = mapper.readTree(json);
                    String apiStatus = root.path("status").asText();
                    if (!"READY".equals(apiStatus) && !"SYNCING".equals(apiStatus) && !"DEGRADED".equals(apiStatus)) {
                        log.error("CRITICAL: Python ML Backend returned HTTP 200 but invalid JSON health state: " + json);
                        System.exit(1);
                    }
                }
                
            } catch (Exception e) {
                log.error("CRITICAL: Python ML Backend is unreachable at http://localhost:5001/health", e);
                System.exit(1);
            }
        }

        // 4. Validate ONOS
        if (!config.isShadowMode()) {
            try {
                URL url = new URL(config.getOnosUrl() + "/onos/v1/devices");
                HttpURLConnection con = (HttpURLConnection) url.openConnection();
                con.setRequestMethod("GET");
                String auth = config.getOnosUser() + ":" + config.getOnosPassword();
                String encodedAuth = java.util.Base64.getEncoder().encodeToString(auth.getBytes());
                con.setRequestProperty("Authorization", "Basic " + encodedAuth);
                con.setConnectTimeout(2000);
                con.setReadTimeout(2000);
                int status = con.getResponseCode();
                if (status != 200) {
                    log.error("CRITICAL: ONOS returned status {}. Expected 200. Check authentication and connectivity.", status);
                    System.exit(1);
                }
            } catch (Exception e) {
                log.error("CRITICAL: ONOS is unreachable at {}", config.getOnosUrl(), e);
                System.exit(1);
            }
        }

        // 5. Initialize Core Components
        TelemetryMetrics metrics = new TelemetryMetrics();
        PredictionPublisher publisher = new PredictionPublisher(config, metrics);
        MLEngine mlEngine = new MLEngine(config, metrics, publisher);
        FlowAssembler flowAssembler = new FlowAssembler(config, mlEngine, publisher, metrics);
        CaptureManager captureManager = new CaptureManager(config, flowAssembler);

        // 6. Print Startup Summary
        System.out.println("==================================");
        System.out.println("Telemetry Service");
        System.out.println("==================================");
        System.out.println(String.format("%-25s %s", "Mode", (config.getPcapFile() != null ? "OFFLINE" : "LIVE")));
        System.out.println(String.format("%-25s %s", "Interface", config.getCaptureInterface()));
        System.out.println(String.format("%-25s %s", "CSV", (config.getCsvOut() != null ? "ENABLED" : "DISABLED")));
        System.out.println(String.format("%-25s %s", "Python ML", (config.isDumpFeatures() ? "SKIPPED" : "READY")));
        System.out.println(String.format("%-25s %s", "ONOS", (config.isShadowMode() ? "SKIPPED" : "READY")));
        System.out.println(String.format("%-25s %s", "Workers", config.getExportCoreThreads()));
        System.out.println(String.format("%-25s %s", "Max Workers", config.getExportMaxThreads()));
        System.out.println(String.format("%-25s %s", "Queue", config.getExportQueueSize()));
        System.out.println(String.format("%-25s %s", "Cleanup", "ENABLED"));
        System.out.println(String.format("%-25s %s", "Idle Timeout (ms)", config.getFlowIdleTimeoutMs()));
        System.out.println(String.format("%-25s %s", "Shutdown Timeout (s)", config.getShutdownTimeoutSeconds()));
        System.out.println(String.format("%-25s %s", "Prediction Endpoint", config.getPredictionEndpoint()));
        System.out.println(String.format("%-25s %s", "Minimum SYNs", config.getMinimumSyns()));
        System.out.println(String.format("%-25s %s", "Shadow Mode", String.valueOf(config.isShadowMode()).toUpperCase()));
        System.out.println(String.format("%-25s %s", "Dump Features", String.valueOf(config.isDumpFeatures()).toUpperCase()));
        System.out.println("==================================");

        // 7. Register Graceful Shutdown Hook
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            log.info("Shutdown signal received. Initiating graceful shutdown sequence...");
            
            log.info("1/4: Stopping packet capture...");
            captureManager.stop();
            
            log.info("2/4: Flushing all active flows...");
            flowAssembler.flushAllFlows();
            
            log.info("3/4: Shutting down internal flow assembler subsystems...");
            flowAssembler.shutdown();
            mlEngine.shutdown();
            
            log.info("4/4: Flushing final metrics...");
            // If metrics had a flush, we would call it here. For now, it just ends.
            
            log.info("Telemetry Service shutdown complete.");
        }, "Telemetry-Shutdown-Hook"));

        // 8. Start capture loop (blocking)
        captureManager.start();
    }
}

package org.sdnsentinel.telemetry;

public class TelemetryConfig {
    private String captureInterface = "mirror0";
    private String pcapFile = null;
    private String onosUrl = "http://localhost:8181";
    private String onosUser = "onos";
    private String onosPassword = "rocks";
    private long flowIdleTimeoutMs = 2000;
    private String predictionEndpoint = "/onos/sdnsentinel/prediction/ingest";
    private String csvOut = null;
    
    private boolean dumpFeatures = false;
    
    // Tiny Flow Qualification configs
    private int minimumUniquePorts = 1;
    private int minimumSyns = 1;
    private long scanWindowMs = 2000;
    
    // Shadow Mode
    private boolean isShadowMode = false;

    public String getCaptureInterface() { return captureInterface; }
    public void setCaptureInterface(String captureInterface) { this.captureInterface = captureInterface; }

    public String getPcapFile() { return pcapFile; }
    public void setPcapFile(String pcapFile) { this.pcapFile = pcapFile; }

    public String getOnosUrl() { return onosUrl; }
    public void setOnosUrl(String onosUrl) { this.onosUrl = onosUrl; }

    public String getOnosUser() { return onosUser; }
    public void setOnosUser(String onosUser) { this.onosUser = onosUser; }

    public String getOnosPassword() { return onosPassword; }
    public void setOnosPassword(String onosPassword) { this.onosPassword = onosPassword; }

    public long getFlowIdleTimeoutMs() { return flowIdleTimeoutMs; }
    public void setFlowIdleTimeoutMs(long flowIdleTimeoutMs) { this.flowIdleTimeoutMs = flowIdleTimeoutMs; }

    public String getPredictionEndpoint() { return predictionEndpoint; }
    public void setPredictionEndpoint(String predictionEndpoint) { this.predictionEndpoint = predictionEndpoint; }

    public String getCsvOut() { return csvOut; }
    public void setCsvOut(String csvOut) { this.csvOut = csvOut; }
    
    public boolean isDumpFeatures() { return dumpFeatures; }
    public void setDumpFeatures(boolean dumpFeatures) { this.dumpFeatures = dumpFeatures; }
    
    public int getMinimumUniquePorts() { return minimumUniquePorts; }
    public void setMinimumUniquePorts(int minimumUniquePorts) { this.minimumUniquePorts = minimumUniquePorts; }
    
    public int getMinimumSyns() { return minimumSyns; }
    public void setMinimumSyns(int minimumSyns) { this.minimumSyns = minimumSyns; }
    
    public long getScanWindowMs() { return scanWindowMs; }
    public void setScanWindowMs(long scanWindowMs) { this.scanWindowMs = scanWindowMs; }
    
    public boolean isShadowMode() { return isShadowMode; }
    public void setShadowMode(boolean shadowMode) { isShadowMode = shadowMode; }
    
    private int shutdownTimeoutSeconds = 10;
    public int getShutdownTimeoutSeconds() { return shutdownTimeoutSeconds; }
    public void setShutdownTimeoutSeconds(int shutdownTimeoutSeconds) { this.shutdownTimeoutSeconds = shutdownTimeoutSeconds; }
    
    private int exportCoreThreads = 8;
    private int exportMaxThreads = 16;
    private int exportQueueSize = 2048;
    
    public int getExportCoreThreads() { return exportCoreThreads; }
    public void setExportCoreThreads(int exportCoreThreads) { this.exportCoreThreads = exportCoreThreads; }
    
    public int getExportMaxThreads() { return exportMaxThreads; }
    public void setExportMaxThreads(int exportMaxThreads) { this.exportMaxThreads = exportMaxThreads; }
    
    public int getExportQueueSize() { return exportQueueSize; }
    public void setExportQueueSize(int exportQueueSize) { this.exportQueueSize = exportQueueSize; }
    
    private String captureFilter = "tcp or udp or icmp";
    public String getCaptureFilter() { return captureFilter; }
    public void setCaptureFilter(String captureFilter) { this.captureFilter = captureFilter; }
    
    private int maxFlowPackets = 5000;
    public int getMaxFlowPackets() { return maxFlowPackets; }
    public void setMaxFlowPackets(int maxFlowPackets) { this.maxFlowPackets = maxFlowPackets; }
    
    private long maxFlowDurationMs = 30000;
    public long getMaxFlowDurationMs() { return maxFlowDurationMs; }
    public void setMaxFlowDurationMs(long maxFlowDurationMs) { this.maxFlowDurationMs = maxFlowDurationMs; }
}

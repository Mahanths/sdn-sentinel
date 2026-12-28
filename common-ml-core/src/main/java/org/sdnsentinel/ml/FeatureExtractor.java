package org.sdnsentinel.ml;

import java.util.HashMap;
import java.util.Map;
import java.util.List;
import java.util.Arrays;

public class FeatureExtractor {

    public static final List<String> FEATURE_SCHEMA = Arrays.asList(
        "Fwd Packet Length Mean",
        "Bwd IAT Std",
        "Flow Bytes/s",
        "Pkt Len Min",
        "Pkt Len Var",
        "Fwd Seg Size Avg",
        "Fwd IAT Total",
        "Fwd Seg Size Min",
        "Fwd IAT Mean",
        "Fwd Packet Length Max",
        "Fwd Packet Length Std",
        "Subflow Fwd Packets",
        "Pkt Len Max",
        "Fwd IAT Min",
        "Pkt Size Avg",
        "Subflow Bwd Bytes",
        "Fwd IAT Max",
        "Flow Pkts/s",
        "Bwd IAT Max",
        "Packet Length Mean",
        "Flow IAT Std",
        "Bwd IAT Tot",
        "Flow IAT Mean",
        "Bwd Pkts/s",
        "Init Bwd Win Byts",
        "Bwd Packet Length Mean",
        "Fwd Packets/s",
        "Bwd IAT Min",
        "Init Fwd Win Byts",
        "Packet Length Std",
        "Bwd Packet Length Std",
        "Subflow Fwd Bytes",
        "Fwd IAT Std",
        "Fwd Header Len",
        "Bwd IAT Mean",
        "TotLen Bwd Pkts",
        "Bwd Seg Size Avg",
        "Fwd Packet Length Min",
        "Bwd Pkt Len Max",
        "Bwd Packet Length Min"
    );

    public Map<String, Double> extractAll(FlowAccumulator accumulator) {
        Map<String, Double> features = new HashMap<>();

        long durationMs = accumulator.getFlowDurationMs();
        long totalBytes = accumulator.getFwdTotalBytes() + accumulator.getBwdTotalBytes();
        long totalPkts = accumulator.getFwdPacketCount() + accumulator.getBwdPacketCount();
        double durationSec = durationMs > 0 ? durationMs / 1000.0 : 0.0;

        features.put("Flow Duration", (double) durationMs * 1000);
        
        features.put("Tot Fwd Pkts", (double) accumulator.getFwdPacketCount());
        features.put("Total Fwd Packets", (double) accumulator.getFwdPacketCount());
        features.put("Subflow Fwd Packets", (double) accumulator.getFwdPacketCount());
        
        features.put("Tot Bwd Pkts", (double) accumulator.getBwdPacketCount());
        features.put("Total Backward Packets", (double) accumulator.getBwdPacketCount());
        
        features.put("TotLen Fwd Pkts", (double) accumulator.getFwdTotalBytes());
        features.put("Total Length of Fwd Packets", (double) accumulator.getFwdTotalBytes());
        features.put("Subflow Fwd Bytes", (double) accumulator.getFwdTotalBytes());
        
        features.put("TotLen Bwd Pkts", (double) accumulator.getBwdTotalBytes());
        features.put("Total Length of Bwd Packets", (double) accumulator.getBwdTotalBytes());
        features.put("Subflow Bwd Bytes", (double) accumulator.getBwdTotalBytes());

        features.put("Fwd Pkt Len Max", (double) accumulator.getFwdPktLenMax());
        features.put("Fwd Packet Length Max", (double) accumulator.getFwdPktLenMax());
        
        features.put("Fwd Pkt Len Min", (double) accumulator.getFwdPktLenMin());
        features.put("Fwd Packet Length Min", (double) accumulator.getFwdPktLenMin());
        
        features.put("Fwd Pkt Len Mean", accumulator.getFwdPktLenMean());
        features.put("Fwd Packet Length Mean", accumulator.getFwdPktLenMean());
        features.put("Fwd Seg Size Avg", accumulator.getFwdPktLenMean()); // CIC-IDS equivalent
        
        features.put("Fwd Pkt Len Std", accumulator.getFwdPktLenStd());
        features.put("Fwd Packet Length Std", accumulator.getFwdPktLenStd());

        features.put("Bwd Pkt Len Max", (double) accumulator.getBwdPktLenMax());
        features.put("Bwd Packet Length Max", (double) accumulator.getBwdPktLenMax());
        
        features.put("Bwd Pkt Len Min", (double) accumulator.getBwdPktLenMin());
        features.put("Bwd Packet Length Min", (double) accumulator.getBwdPktLenMin());
        
        features.put("Bwd Pkt Len Mean", accumulator.getBwdPktLenMean());
        features.put("Bwd Packet Length Mean", accumulator.getBwdPktLenMean());
        features.put("Bwd Seg Size Avg", accumulator.getBwdPktLenMean()); // CIC-IDS equivalent
        
        features.put("Bwd Pkt Len Std", accumulator.getBwdPktLenStd());
        features.put("Bwd Packet Length Std", accumulator.getBwdPktLenStd());

        features.put("Flow Byts/s", durationSec > 0 ? totalBytes / durationSec : 0.0);
        features.put("Flow Bytes/s", durationSec > 0 ? totalBytes / durationSec : 0.0);
        
        features.put("Flow Pkts/s", durationSec > 0 ? totalPkts / durationSec : 0.0);
        features.put("Flow Packets/s", durationSec > 0 ? totalPkts / durationSec : 0.0);

        features.put("Flow IAT Mean", accumulator.getFlowIatMean() * 1000);
        features.put("Flow IAT Std", accumulator.getFlowIatStd() * 1000);
        features.put("Flow IAT Max", (double) accumulator.getFlowIatMax() * 1000);
        features.put("Flow IAT Min", (double) accumulator.getFlowIatMin() * 1000);

        features.put("Fwd IAT Tot", (double) accumulator.getFwdIatTotal() * 1000);
        features.put("Fwd IAT Total", (double) accumulator.getFwdIatTotal() * 1000);
        
        features.put("Fwd IAT Mean", accumulator.getFwdIatMean() * 1000);
        features.put("Fwd IAT Std", accumulator.getFwdIatStd() * 1000);
        features.put("Fwd IAT Max", (double) accumulator.getFwdIatMax() * 1000);
        features.put("Fwd IAT Min", (double) accumulator.getFwdIatMin() * 1000);

        features.put("Bwd IAT Tot", (double) accumulator.getBwdIatTotal() * 1000);
        features.put("Bwd IAT Total", (double) accumulator.getBwdIatTotal() * 1000);
        
        features.put("Bwd IAT Mean", accumulator.getBwdIatMean() * 1000);
        features.put("Bwd IAT Std", accumulator.getBwdIatStd() * 1000);
        features.put("Bwd IAT Max", (double) accumulator.getBwdIatMax() * 1000);
        features.put("Bwd IAT Min", (double) accumulator.getBwdIatMin() * 1000);

        features.put("Fwd PSH Flags", (double) accumulator.getFwdPshFlags());
        features.put("Bwd PSH Flags", (double) accumulator.getBwdPshFlags());
        features.put("Fwd URG Flags", (double) accumulator.getFwdUrgFlags());
        features.put("Bwd URG Flags", (double) accumulator.getBwdUrgFlags());

        features.put("Fwd Header Len", (double) accumulator.getFwdHeaderLen());
        features.put("Fwd Header Length", (double) accumulator.getFwdHeaderLen());
        
        features.put("Bwd Header Len", (double) accumulator.getBwdHeaderLen());
        features.put("Bwd Header Length", (double) accumulator.getBwdHeaderLen());

        features.put("Fwd Pkts/s", durationSec > 0 ? accumulator.getFwdPacketCount() / durationSec : 0.0);
        features.put("Fwd Packets/s", durationSec > 0 ? accumulator.getFwdPacketCount() / durationSec : 0.0);
        
        features.put("Bwd Pkts/s", durationSec > 0 ? accumulator.getBwdPacketCount() / durationSec : 0.0);
        features.put("Bwd Packets/s", durationSec > 0 ? accumulator.getBwdPacketCount() / durationSec : 0.0);

        features.put("Pkt Len Min", (double) accumulator.getFlowPktLenMin());
        features.put("Min Packet Length", (double) accumulator.getFlowPktLenMin());
        
        features.put("Pkt Len Max", (double) accumulator.getFlowPktLenMax());
        features.put("Max Packet Length", (double) accumulator.getFlowPktLenMax());
        
        features.put("Pkt Len Mean", accumulator.getFlowPktLenMean());
        features.put("Packet Length Mean", accumulator.getFlowPktLenMean());
        features.put("Pkt Size Avg", accumulator.getFlowPktLenMean()); // CIC-IDS equivalent
        
        features.put("Packet Length Std", accumulator.getFlowPktLenStd());
        features.put("Pkt Len Std", accumulator.getFlowPktLenStd());
        
        features.put("Pkt Len Var", accumulator.getFlowPktLenVar());
        features.put("Packet Length Variance", accumulator.getFlowPktLenVar());

        features.put("Init Fwd Win Byts", (double) accumulator.getInitFwdWinByts());
        features.put("Init_Win_bytes_forward", (double) accumulator.getInitFwdWinByts());
        
        features.put("Init Bwd Win Byts", (double) accumulator.getInitBwdWinByts());
        features.put("Init_Win_bytes_backward", (double) accumulator.getInitBwdWinByts());
        
        features.put("Fwd Seg Size Min", (double) accumulator.getFwdSegSizeMin());
        features.put("min_seg_size_forward", (double) accumulator.getFwdSegSizeMin());

        return features;
    }

    public double[] extractOrdered(FlowAccumulator accumulator, List<String> featureOrder) {
        Map<String, Double> allFeatures = extractAll(accumulator);
        double[] ordered = new double[featureOrder.size()];
        for (int i = 0; i < featureOrder.size(); i++) {
            ordered[i] = allFeatures.getOrDefault(featureOrder.get(i), 0.0);
        }
        
        if (ordered.length != 40) {
            throw new IllegalStateException("Feature Extractor must emit exactly 40 features. Emitted: " + ordered.length);
        }
        
        return ordered;
    }
    
    // For Phase 5 REST Backend Integration
    public double[] extract(FlowAccumulator accumulator) {
        return extractOrdered(accumulator, FEATURE_SCHEMA);
    }
}

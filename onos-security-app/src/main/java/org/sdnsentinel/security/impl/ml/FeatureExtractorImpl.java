package org.sdnsentinel.security.impl.ml;

import org.osgi.service.component.annotations.Component;
import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.service.ml.FeatureExtractor;

/**
 * Transforms a FlowAccumulator into the strict 40-feature ML input vector.
 * Maps exact CIC-IDS features in the exact order trained in feature_list_v2.json.
 */
@Component(immediate = true, service = FeatureExtractor.class)
public class FeatureExtractorImpl implements FeatureExtractor {

    @Override
    public FlowFeatureVector extract(FlowAccumulator accumulator) {
        double[] features = new double[40];

        // Ensure we don't divide by zero for rates
        long durationMs = accumulator.getFlowDurationMs();
        double durationSec = durationMs > 0 ? durationMs / 1000.0 : 0.0001; // Avoid divide by zero
        
        long totalBytes = accumulator.getFwdTotalBytes() + accumulator.getBwdTotalBytes();
        long totalPkts = accumulator.getFwdPacketCount() + accumulator.getBwdPacketCount();

        // 0: Flow Duration (microseconds mapping for CIC-IDS, usually scaled, we keep as ms * 1000)
        features[0] = (double) durationMs * 1000;
        
        // 1-4: Basic counts
        features[1] = accumulator.getFwdPacketCount();
        features[2] = accumulator.getBwdPacketCount();
        features[3] = accumulator.getFwdTotalBytes();
        features[4] = accumulator.getBwdTotalBytes();

        // 5-8: Fwd Packet Length
        features[5] = accumulator.getFwdPktLenMax();
        features[6] = accumulator.getFwdPktLenMin();
        features[7] = accumulator.getFwdPktLenMean();
        features[8] = accumulator.getFwdPktLenStd();

        // 9-12: Bwd Packet Length
        features[9] = accumulator.getBwdPktLenMax();
        features[10] = accumulator.getBwdPktLenMin();
        features[11] = accumulator.getBwdPktLenMean();
        features[12] = accumulator.getBwdPktLenStd();

        // 13-14: Flow Rates
        features[13] = totalBytes / durationSec; // Flow Bytes/s
        features[14] = totalPkts / durationSec;  // Flow Pkts/s

        // 15-18: Flow IAT (Scale ms to us to match CIC-IDS typical scale)
        features[15] = accumulator.getFlowIatMean() * 1000;
        features[16] = accumulator.getFlowIatStd() * 1000;
        features[17] = (double) accumulator.getFlowIatMax() * 1000;
        features[18] = (double) accumulator.getFlowIatMin() * 1000;

        // 19-24: Fwd IAT
        features[19] = (double) accumulator.getFwdIatTotal() * 1000;
        features[20] = accumulator.getFwdIatMean() * 1000;
        features[21] = accumulator.getFwdIatStd() * 1000;
        features[22] = (double) accumulator.getFwdIatMax() * 1000;
        features[23] = (double) accumulator.getFwdIatMin() * 1000;

        // 25-29: Bwd IAT
        features[24] = (double) accumulator.getBwdIatTotal() * 1000;
        features[25] = accumulator.getBwdIatMean() * 1000;
        features[26] = accumulator.getBwdIatStd() * 1000;
        features[27] = (double) accumulator.getBwdIatMax() * 1000;
        features[28] = (double) accumulator.getBwdIatMin() * 1000;

        // 30-33: Flags
        features[29] = accumulator.getFwdPshFlags();
        features[30] = accumulator.getBwdPshFlags();
        features[31] = accumulator.getFwdUrgFlags();
        features[32] = accumulator.getBwdUrgFlags();

        // 34-35: Header Lengths
        features[33] = accumulator.getFwdHeaderLen();
        features[34] = accumulator.getBwdHeaderLen();

        // 36-37: Directional Rates
        features[35] = accumulator.getFwdPacketCount() / durationSec; // Fwd Pkts/s
        features[36] = accumulator.getBwdPacketCount() / durationSec; // Bwd Pkts/s

        // 38-40: Global Packet Lengths (wait, it's 38, 39, 40)
        features[37] = accumulator.getFlowPktLenMin();
        features[38] = accumulator.getFlowPktLenMax();
        features[39] = accumulator.getFlowPktLenMean();

        FlowFeatureVector vector = new FlowFeatureVector(features);
        if (org.slf4j.LoggerFactory.getLogger(getClass()).isDebugEnabled()) {
            org.slf4j.LoggerFactory.getLogger(getClass()).debug("Extracted 40 Features: {}", java.util.Arrays.toString(features));
        }
        return vector;
    }
}

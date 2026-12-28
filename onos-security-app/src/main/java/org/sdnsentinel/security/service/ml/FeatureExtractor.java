package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;

/**
 * Extracts strictly 40 features from a network flow accumulator, 
 * matching the order specified in feature_list_v2.json.
 */
public interface FeatureExtractor {
    
    /**
     * Extracts EXACTLY 40 features in the correct order.
     * @param accumulator The temporary flow state tracking packet sizes and IATs
     * @return FlowFeatureVector containing the 40-dimensional double array
     */
    FlowFeatureVector extract(FlowAccumulator accumulator);
}

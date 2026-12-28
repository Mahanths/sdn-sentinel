package org.sdnsentinel.security.validation;

import org.sdnsentinel.security.model.PredictionRecord;

/**
 * Validates inbound ML predictions to ensure telemetry integrity before policy evaluation.
 */
public interface PredictionValidator {

    /**
     * Validates a prediction record.
     * If validation fails, sets the status to REJECTED and updates the rejectionReason on the record.
     *
     * @param record The prediction record to validate.
     * @return true if valid, false if rejected.
     */
    boolean validate(PredictionRecord record);
}

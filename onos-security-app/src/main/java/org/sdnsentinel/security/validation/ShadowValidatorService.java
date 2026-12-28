package org.sdnsentinel.security.validation;

import org.sdnsentinel.security.event.LegacyPredictionEvent;
import org.sdnsentinel.security.event.TelemetryPredictionEvent;

public interface ShadowValidatorService {

    void submitLegacyEvent(LegacyPredictionEvent event);

    void submitTelemetryEvent(TelemetryPredictionEvent event);

    String generateValidationReportJson();
}

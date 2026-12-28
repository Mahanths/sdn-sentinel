package org.sdnsentinel.security.impl.ml;

import org.onosproject.cfg.ComponentConfigService;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.ml.EvaluationResult;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.model.ml.FlowContext.FlowState;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;
import org.sdnsentinel.security.service.ml.FeatureExtractor;
import org.sdnsentinel.security.service.ml.FlowStateMachineService;
import org.sdnsentinel.security.service.ml.MLInferenceService;
import org.sdnsentinel.security.service.ml.ShadowInferenceService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;

import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.MeterProfile;

@Component(immediate = true, property = {
    "attackThreshold:Double=0.90",
    "inspectThreshold:Double=0.75",
    "verificationMode:Boolean=false"
})
public class FlowStateMachineManagerImpl implements FlowStateMachineService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ComponentConfigService cfgService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FeatureExtractor featureExtractor;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MLInferenceService mlInferenceService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ShadowInferenceService shadowInferenceService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected EnforcementCommandBus commandBus;
    
    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected LiveRegressionLogger liveRegressionLogger;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.sdnsentinel.security.validation.ShadowValidatorService shadowValidatorService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected org.sdnsentinel.security.service.TrustManagerService trustManagerService;
    
    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.sdnsentinel.security.service.ml.TrafficAggregationService trafficAggregationService;

    // Configuration thresholds
    private double attackThreshold = 0.90;
    private double inspectThreshold = 0.75;
    private boolean verificationMode = false;

    @Activate
    protected void activate() {
        cfgService.registerProperties(getClass());
        log.info("FlowStateMachineManagerImpl activated.");
    }

    @Deactivate
    protected void deactivate() {
        cfgService.unregisterProperties(getClass(), false);
        log.info("FlowStateMachineManagerImpl deactivated.");
    }

    @Modified
    public void modified(ComponentContext context) {
        if (context != null && context.getProperties() != null) {
            Object vMode = context.getProperties().get("verificationMode");
            if (vMode != null) {
                verificationMode = Boolean.parseBoolean(vMode.toString());
            }
        }
        log.info("FlowStateMachineManagerImpl configuration modified. verificationMode={}", verificationMode);
    }

    @Override
    public EvaluationResult evaluateVolumetricThreat(FlowContext context) {
        if (context == null || context.getCurrentState() == FlowState.EXPIRED) {
            return EvaluationResult.failure("Ignored");
        }
        
        try {
            String[] parts = context.getFlowKey().split("-");
            if (parts.length >= 2) {
                String dstPart = parts[1];
                String dstIpStr = dstPart.split(":")[0];
                org.onlab.packet.IpAddress dstIp = org.onlab.packet.IpAddress.valueOf(dstIpStr);
                
                org.sdnsentinel.security.model.ml.DestinationThreatAssessment assessment = 
                    trafficAggregationService.getDestinationAssessment(dstIp);
                    
                if (assessment != null && assessment.getSeverity() >= 2) {
                    log.warn("[GATEKEEPER] VOLUMETRIC ATTACK DETECTED on {}. Reason: {}. Blocking flow {}.", 
                             dstIp, assessment.getReason(), context.getFlowKey());
                    transitionTo(context, FlowState.BLOCKED);
                    
                    if (commandBus != null) {
                        String mac = context.getAccumulator().getSourceMac().toString();
                        ManualEnforcementCommand blockCommand = new ManualEnforcementCommand(
                                java.util.UUID.randomUUID().toString(),
                                "VOLUMETRIC-" + mac,
                                "ML-Gatekeeper",
                                "N/A",
                                "Volumetric Attack: " + assessment.getReason(),
                                null,
                                null,
                                mac,
                                "POLICY-VOLUMETRIC-BLOCK",
                                ActionProfile.HARD_BLOCK,
                                MeterProfile.LOW,
                                0.0,
                                null,
                                Boolean.FALSE
                        );
                        commandBus.dispatch(blockCommand);
                    }
                    return EvaluationResult.success(FlowState.BLOCKED);
                }
            }
        } catch (Exception e) {
            log.debug("Failed to evaluate volumetric sensor for flow {}", context.getFlowKey(), e);
        }
        return EvaluationResult.failure("No threat");
    }

    @Override
    public EvaluationResult processMlEvaluation(FlowContext context) {
        if (context == null || context.getCurrentState() == FlowState.EXPIRED) {
            return EvaluationResult.failure("Ignored");
        }
        
        if (context.getAccumulator() == null) {
            return EvaluationResult.failure("Invalid ML Context");
        }
        
        try {
            // Explicitly transition to INSPECTING to represent active ML evaluation
            transitionTo(context, FlowState.INSPECTING);

            // 1. Extract exactly 40 features
            FlowFeatureVector featureVector = featureExtractor.extract(context.getAccumulator());
            if (featureVector == null) {
                return EvaluationResult.failure("Feature extraction returned null");
            }

            // 2. Wrap into MLContext
            MLContext mlContext = new MLContext(
                org.onosproject.net.HostId.hostId(context.getAccumulator().getSourceMac(), org.onlab.packet.VlanId.NONE),
                context.getFwdEdgeDevice(),
                context.getAccumulator().getSourceMac(),
                org.onlab.packet.VlanId.NONE,
                Instant.now(),
                featureVector
            );

            // 3. Delegate to ML Inference Service (Handles Isolation Forest + XGBoost)
            PredictionResult prediction = mlInferenceService.predict(mlContext);
            if (prediction == null) {
                return EvaluationResult.failure("ML inference returned null");
            }

            // 4. Log to Shadow Mode (for now, prevents touching live enforcement engine)
            shadowInferenceService.processShadowInference(mlContext);

            String label = prediction.getPredictedClass() == 0 ? "Normal" : "Attack";
            log.info("\n=== ML EVALUATION RESULT ===\n" +
                     "Flow ID                   : {}\n" +
                     "Isolation Forest Score    : {}\n" +
                     "Anomaly Decision          : {}\n" +
                     "XGBoost Label             : {}\n" +
                     "Classification Confidence : {}\n" +
                     "============================",
                     context.getFlowKey(),
                     String.format("%.4f", prediction.getAnomalyScore()),
                     prediction.isOutlier() ? "OUTLIER" : "BENIGN",
                     label,
                     String.format("%.4f", prediction.getConfidence()));

            // 5. Gatekeeper Logic & State Machine Transition
            EvaluationResult result = applyStateTransitions(context, prediction);
            
            if (liveRegressionLogger != null) {
                float baselineTrust = 100.0f; // Default
                liveRegressionLogger.logFlowEvaluation(context, prediction, result, baselineTrust);
                
                // Pass features to logger
                if (featureVector != null && featureVector.getFeatures() != null) {
                    liveRegressionLogger.logFeatures(context.getFlowKey(), featureVector.getFeatures());
                }
            }

            if (shadowValidatorService != null) {
                try {
                    String flowKey = context.getFlowKey(); // format: srcIp:srcPort-dstIp:dstPort-protocol
                    if (flowKey != null && flowKey.contains("-") && flowKey.contains(":")) {
                        String[] parts = flowKey.split("-");
                        if (parts.length >= 3) {
                            String[] srcParts = parts[0].split(":");
                            String[] dstParts = parts[1].split(":");
                            int protocol = Integer.parseInt(parts[2]);
                            
                            org.sdnsentinel.security.validation.FlowCorrelationKey key = new org.sdnsentinel.security.validation.FlowCorrelationKey(
                                    srcParts[0], dstParts[0], Integer.parseInt(srcParts[1]), Integer.parseInt(dstParts[1]), protocol, System.currentTimeMillis()
                            );
                            
                            String policyId = "POLICY_DEFAULT_MONITORED";
                            if (result.getResultingState() == FlowState.BLOCKED) {
                                policyId = "POLICY_ML_BLOCK";
                            } else if (result.getResultingState() == FlowState.BYPASS) {
                                policyId = "POLICY_INFRA_TRUSTED";
                            }
                            
                            org.sdnsentinel.security.event.LegacyPredictionEvent event = new org.sdnsentinel.security.event.LegacyPredictionEvent(
                                    key,
                                    featureVector != null ? featureVector.getFeatures() : new double[40],
                                    prediction.getPredictedClass(),
                                    prediction.getConfidence(),
                                    prediction.getAnomalyScore(),
                                    "IsolationForest+XGBoost(Legacy)",
                                    "cic-ids2017-40",
                                    "binary",
                                    100.0f,
                                    0.0f, // No dynamic penalty in legacy
                                    0.0f,
                                    100.0f,
                                    policyId,
                                    prediction.getLatencyNs()
                            );
                            shadowValidatorService.submitLegacyEvent(event);
                        }
                    }
                } catch (Exception e) {
                    log.warn("Failed to publish LegacyPredictionEvent to ShadowValidator: {}", e.getMessage());
                }
            }

            return result;
            
        } catch (Exception e) {
            log.error("Exception during state machine evaluation for {}", context.getFlowKey(), e);
            return EvaluationResult.failure(e.getMessage());
        }
    }

    private EvaluationResult applyStateTransitions(FlowContext context, PredictionResult prediction) {
        boolean isAnomaly = prediction.isOutlier();
        int predictedClass = prediction.getPredictedClass();
        double confidence = prediction.getConfidence();

        // --- PHASE 1 MININET FUNCTIONAL VERIFICATION OVERRIDE ---
        // During functional verification in Mininet, timing features (10ms) mask physical attacks (47us).
        // To verify the enforcement pipeline, we conditionally trigger the enforcement gate if the
        // anomaly score rises above a temporary threshold, without tampering with the raw ML predictions.
        boolean verificationTriggered = false;
        if (verificationMode && prediction.getAnomalyScore() > 0.10) {
            verificationTriggered = true;
            log.warn("********** VERIFICATION MODE ENABLED **********");
            log.warn("[VERIFICATION MODE] Anomaly score {} exceeds temporary threshold. Triggering pipeline validation.", prediction.getAnomalyScore());
        }
        // --------------------------------------------------------

        // Isolation Forest Gatekeeper
        if (!isAnomaly && !verificationTriggered) {
            // Normal Traffic -> Bypass hardware acceleration
            transitionTo(context, FlowState.NORMAL);
            transitionTo(context, FlowState.BYPASS);
            
            // TODO: In Phase 13, trigger FlowRuleService to install bypass rule
            log.debug("[GATEKEEPER] Flow {} marked NORMAL (Bypass enabled).", context.getFlowKey());
            return EvaluationResult.success(FlowState.BYPASS);
        }

        // It is an Outlier (or Verification Triggered). Evaluate XGBoost Class and Confidence.
        if (verificationTriggered || (predictedClass == 1 && confidence >= attackThreshold)) {
            transitionTo(context, FlowState.ATTACK);
            transitionTo(context, FlowState.BLOCKED);
            
            // TODO: In Phase 13, trigger TrustEngine and EnforcementEngine to DROP
            log.warn("[GATEKEEPER] Flow {} marked ATTACK (confidence={}). Triggering BLOCK.", context.getFlowKey(), confidence);

            if (commandBus != null) {
                String mac = context.getAccumulator().getSourceMac().toString();
                ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                        java.util.UUID.randomUUID().toString(),
                        "ML-BLOCK-" + mac + "-" + System.currentTimeMillis(),
                        "ML-Gatekeeper",
                        "N/A",
                        "ML detected attack or Verification Mode triggered",
                        null,
                        null,
                        mac,
                        "POLICY-ML-BLOCK",
                        ActionProfile.HARD_BLOCK,
                        MeterProfile.LOW,
                        0.0,
                        null,
                        Boolean.FALSE
                );
                commandBus.dispatch(cmd);
                log.info("[GATEKEEPER] Dispatched ManualEnforcementCommand for MAC {}", mac);
            } else {
                log.warn("[GATEKEEPER] EnforcementCommandBus is null, cannot dispatch BLOCK command for {}", context.getFlowKey());
            }

            return EvaluationResult.success(FlowState.BLOCKED);
            
        } else if (predictedClass == 1 && confidence >= inspectThreshold) {
            transitionTo(context, FlowState.SUSPICIOUS);
            
            // Keep inspecting. Do not bypass.
            log.info("[GATEKEEPER] Flow {} marked SUSPICIOUS (confidence={}). Re-inspecting.", context.getFlowKey(), confidence);
            return EvaluationResult.success(FlowState.SUSPICIOUS);
            
        } else {
            // False positive from Isolation Forest. XGBoost says it's normal (Class 0) or low confidence.
            transitionTo(context, FlowState.NORMAL);
            transitionTo(context, FlowState.BYPASS);
            
            log.debug("[GATEKEEPER] Flow {} outlier dismissed (XGB Class={}, confidence={}). Marking NORMAL (Bypass enabled).", 
                      context.getFlowKey(), predictedClass, confidence);
            return EvaluationResult.success(FlowState.BYPASS);
        }
    }

    /**
     * Strictly controls transitions and logs state changes.
     */
    private void transitionTo(FlowContext context, FlowState newState) {
        FlowState oldState = context.getCurrentState();
        context.setCurrentState(newState);
        log.trace("Flow {} transitioned: {} -> {}", context.getFlowKey(), oldState, newState);
    }
}

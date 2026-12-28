package org.sdnsentinel.security.impl.coordinator;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.onosproject.net.Device;
import org.onosproject.net.device.DeviceService;
import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.meter.DefaultMeterRequest;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterCellId;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterRequest;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.service.EnforcementRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@Component(immediate = true, service = RecoveryCoordinator.class)
public class RecoveryCoordinatorImpl implements RecoveryCoordinator {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected EnforcementRepository enforcementRepository;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowRuleService flowRuleService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MeterService meterService;
    
    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected DeviceService deviceService;

    private ScheduledExecutorService executor;

    @Activate
    public void activate() {
        log.info("Activating RecoveryCoordinatorImpl...");
        executor = Executors.newSingleThreadScheduledExecutor();
        executor.scheduleAtFixedRate(this::performBackgroundCleanup, 60, 60, TimeUnit.SECONDS);
    }

    @Deactivate
    public void deactivate() {
        if (executor != null) {
            executor.shutdownNow();
        }
        log.info("Deactivated RecoveryCoordinatorImpl...");
    }
    
    public void setEnforcementRepository(EnforcementRepository repo) { this.enforcementRepository = repo; }
    public void setFlowRuleService(FlowRuleService flowRuleService) { this.flowRuleService = flowRuleService; }
    public void setMeterService(MeterService meterService) { this.meterService = meterService; }
    public void setDeviceService(DeviceService deviceService) { this.deviceService = deviceService; }

    @Override
    public List<EnforcementTransactionRecord> reconcileOnBoot(EnforcementTimeoutConfig config) {
        log.info("[Recovery] Performing startup reconciliation of transactions...");
        List<EnforcementTransactionRecord> reconciled = new ArrayList<>();
        if (enforcementRepository != null) {
            List<EnforcementTransactionRecord> active = enforcementRepository.getInFlightTransactions();
            for (EnforcementTransactionRecord tx : active) {
                if (!tx.getCurrentState().isTerminal()) {
                    log.warn("[Recovery] Found dangling transaction {}, marking as failed", tx.getTransactionId());
                    EnforcementTransactionRecord updated = tx.transitionTo(EnforcementState.FAILED_TIMEOUT, "Application Restarted");
                    enforcementRepository.save(updated);
                    reconciled.add(updated);
                }
            }
        }
        performBackgroundCleanup();
        return reconciled;
    }

    @Override
    public EnforcementTransactionRecord reconcile(EnforcementTransactionRecord record, EnforcementTimeoutConfig config) {
        if (!record.getCurrentState().isTerminal()) {
            return record.transitionTo(EnforcementState.FAILED_TIMEOUT, "Reconciled Failure");
        }
        return record;
    }

    private void performBackgroundCleanup() {
        log.info("[Recovery] Performing background stale flow and orphan meter cleanup...");
        try {
            if (deviceService == null || flowRuleService == null || meterService == null) return;
            
            for (Device dev : deviceService.getAvailableDevices()) {
                // Find active meters owned by SDN Sentinel
                java.util.List<Meter> activeMeters = new ArrayList<>();
                for (Meter m : meterService.getMeters(dev.id())) {
                    if (m.appId() != null
                            && SecurityConstants.APP_ID.equals(m.appId().name())
                            && (m.state() == MeterState.ADDED || m.state() == MeterState.PENDING_ADD)) {
                        activeMeters.add(m);
                    }
                }

                Set<Long> referencedMeterNums = new HashSet<>();
                StringBuilder allTreatments = new StringBuilder();
                for (FlowEntry flow : flowRuleService.getFlowEntries(dev.id())) {
                    if (flow.appId() == 1 || flow.treatment() == null) continue;
                    allTreatments.append(flow.treatment().toString().toUpperCase()).append('\n');
                    if (flow.treatment().meters() != null) {
                        for (org.onosproject.net.flow.instructions.Instructions.MeterInstruction mi : flow.treatment().meters()) {
                            if (mi != null && mi.meterId() != null) {
                                referencedMeterNums.add(mi.meterId().id());
                            }
                        }
                    }
                }
                String treatStr = allTreatments.toString();

                // Cleanup unreferenced orphan meters
                for (Meter m : activeMeters) {
                    MeterCellId cellId = m.meterCellId();
                    String hexId = cellId.toString().toUpperCase();
                    String decId = (cellId instanceof MeterId) ? Long.toString(((MeterId) cellId).id()) : hexId;
                    boolean referencedByStruct = (cellId instanceof MeterId) && referencedMeterNums.contains(((MeterId) cellId).id());
                    boolean referenced = referencedByStruct
                            || treatStr.contains("METER:" + hexId)
                            || treatStr.contains("METER:" + decId)
                            || treatStr.contains("METER=" + hexId)
                            || treatStr.contains("METER=" + decId);
                    if (!referenced) {
                        // R09-03/R09-04: Never withdraw PENDING_ADD/PENDING_REMOVE meters during background recovery,
                        // and preserve isBurst() symmetrically on withdraw requests.
                        if (m.state() == org.onosproject.net.meter.MeterState.PENDING_ADD
                                || m.state() == org.onosproject.net.meter.MeterState.PENDING_REMOVE) {
                            log.debug("[Recovery] Skipping meter {} in transitional state {} on {}", decId, m.state(), dev.id());
                            continue;
                        }
                        if (m.appId() == null) {
                            log.warn("[Recovery] Skipping orphan meter {} on {}: null appId", decId, dev.id());
                            continue;
                        }
                        log.warn("[Recovery] Orphan meter detected on dev {}, id {} (dec={}). Withdrawing...", dev.id(), hexId, decId);
                        MeterRequest.Builder wBuilder = DefaultMeterRequest.builder()
                                .forDevice(dev.id())
                                .fromApp(m.appId())
                                .withUnit(m.unit())
                                .withBands(m.bands());
                        if (m.isBurst()) {
                            wBuilder.burst();
                        }
                        meterService.withdraw(wBuilder.remove(), cellId);
                    }
                }
            }
        } catch (Exception e) {
            log.error("[Recovery] Background cleanup failed: ", e);
        }
    }
}

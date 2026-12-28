package org.sdnsentinel.security.impl;

import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.net.DeviceId;
import org.onosproject.net.device.DeviceService;
import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashSet;
import java.util.Set;

/**
 * Single ONOS data plane boundary (`Rule 15`).
 * Implements {@link DataplaneAdapter} as a strictly read-only observation engine (`Refinement 5`).
 * All ONOS flow/meter/device imports are confined inside this component.
 */
@Component(immediate = true, service = DataplaneAdapter.class)
public class OnosDataplaneAdapter implements DataplaneAdapter {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowRuleService flowRuleService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MeterService meterService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected DeviceService deviceService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected CoreService coreService;

    private ApplicationId appId;

    @Activate
    protected void activate() {
        log.info("Activating OnosDataplaneAdapter (Read-Only Hardware Boundary)...");
        if (coreService != null) {
            appId = coreService.registerApplication(SecurityConstants.APP_ID);
        }
        log.info("OnosDataplaneAdapter activated with Application ID: {}", appId != null ? appId.id() : "mock");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating OnosDataplaneAdapter...");
        log.info("OnosDataplaneAdapter deactivated.");
    }

    @Override
    public boolean isDeviceAvailable(String deviceId) {
        if (deviceId == null || deviceId.trim().isEmpty()) return false;
        if (deviceService == null) return true; // Offline/test harness pass
        try {
            return deviceService.isAvailable(DeviceId.deviceId(deviceId.trim()));
        } catch (Exception e) {
            log.warn("Error checking device availability for {}: {}", deviceId, e.getMessage());
            return false;
        }
    }

    @Override
    public Set<String> readFlowIds(String deviceId, int tableId, String macFilter) {
        Set<String> matchedIds = new HashSet<>();
        if (flowRuleService == null || appId == null) {
            return matchedIds; // Or test harness mode
        }
        try {
            DeviceId expectedDevice = (deviceId != null && !deviceId.trim().isEmpty() && !"Unknown".equalsIgnoreCase(deviceId.trim()))
                    ? DeviceId.deviceId(deviceId.trim())
                    : null;
            String normMac = macFilter != null ? macFilter.trim().toUpperCase() : null;
            for (FlowEntry entry : flowRuleService.getFlowEntriesById(appId)) {
                if (expectedDevice != null && !expectedDevice.equals(entry.deviceId())) {
                    continue;
                }
                if (entry.table().type() == org.onosproject.net.flow.TableId.Type.INDEX
                        && ((org.onosproject.net.flow.IndexTableId) entry.table()).id() == tableId
                        && (entry.state() == FlowEntry.FlowEntryState.ADDED || entry.state() == FlowEntry.FlowEntryState.PENDING_ADD)) {
                    if (entry.appId() == appId.id()) {
                        if (normMac == null || (entry.selector() != null && entry.selector().criteria().toString().toUpperCase().contains(normMac))) {
                            matchedIds.add(entry.id().toString());
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Error reading active Table {} flows from device {}: {}", tableId, deviceId, e.getMessage());
        }
        return matchedIds;
    }

    @Override
    public Set<String> readFlowSelectors(String deviceId, int tableId) {
        Set<String> selectors = new HashSet<>();
        if (flowRuleService == null || appId == null) {
            return selectors;
        }
        try {
            DeviceId expectedDevice = (deviceId != null && !deviceId.trim().isEmpty() && !"Unknown".equalsIgnoreCase(deviceId.trim()))
                    ? DeviceId.deviceId(deviceId.trim())
                    : null;
            for (FlowEntry entry : flowRuleService.getFlowEntriesById(appId)) {
                if (expectedDevice != null && !expectedDevice.equals(entry.deviceId())) {
                    continue;
                }
                if (entry.table().type() == org.onosproject.net.flow.TableId.Type.INDEX
                        && ((org.onosproject.net.flow.IndexTableId) entry.table()).id() == tableId
                        && entry.selector() != null) {
                    if (entry.state() == FlowEntry.FlowEntryState.ADDED || entry.state() == FlowEntry.FlowEntryState.PENDING_ADD) {
                        String crit = entry.selector().criteria().toString().toUpperCase();
                        String treat = "";
                        if (entry.treatment() != null) {
                            String rawTreat = entry.treatment().toString().toUpperCase();
                            boolean hasNoAction = entry.treatment().allInstructions().stream()
                                    .anyMatch(i -> i.type() == org.onosproject.net.flow.instructions.Instruction.Type.NOACTION);
                            boolean hasOutput = entry.treatment().allInstructions().stream()
                                    .anyMatch(i -> i.type() == org.onosproject.net.flow.instructions.Instruction.Type.OUTPUT);
                            treat = " | TREATMENT:" + rawTreat + (hasNoAction && !hasOutput ? " DROP" : "");
                        }
                        selectors.add(crit + treat);
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Error reading flow criteria selectors from Table {} on device {}: {}", tableId, deviceId, e.getMessage());
        }
        return selectors;
    }

    @Override
    public Set<String> readMeterIds(String deviceId) {
        Set<String> meters = new HashSet<>();
        if (meterService == null || deviceId == null) {
            return meters;
        }
        try {
            DeviceId did = DeviceId.deviceId(deviceId.trim());
            // Filter strictly for active ONOS meters in ADDED or PENDING_ADD state owned by this app.
            meterService.getMeters(did).forEach(m -> {
                if ((appId == null || m.appId() == null || m.appId().id() == appId.id())
                        && (m.state() == MeterState.ADDED || m.state() == MeterState.PENDING_ADD)) {
                    meters.add(MeterManagerImpl.formatMeterCellId(m.meterCellId()));
                }
            });
        } catch (Exception e) {
            log.warn("Error reading meters from device {}: {}", deviceId, e.getMessage());
        }
        return meters;
    }

    // --- Test Setters ---
    public void setFlowRuleService(FlowRuleService flowRuleService) { this.flowRuleService = flowRuleService; }
    public void setMeterService(MeterService meterService) { this.meterService = meterService; }
    public void setDeviceService(DeviceService deviceService) { this.deviceService = deviceService; }
    public void setCoreService(CoreService coreService) {
        this.coreService = coreService;
        if (coreService != null) {
            this.appId = coreService.registerApplication(SecurityConstants.APP_ID);
        }
    }
}

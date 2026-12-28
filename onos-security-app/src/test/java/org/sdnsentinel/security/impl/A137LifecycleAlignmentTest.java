package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.Test;
import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.net.DeviceId;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterCellId;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterRequest;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.EnforcementService;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * A1.3.7 regression tests verifying ONOS polling alignment, bounded watchdog SLA overload,
 * and MeterManagerImpl withdrawal-confirmation fencing before replacement allocation.
 */
public class A137LifecycleAlignmentTest {

    @Test
    void testDefaultsExceedOnosProviderPollIntervals() {
        long flowVerifyWindowMs = (long) (SecurityConstants.VERIFICATION_RETRIES - 1) * SecurityConstants.VERIFICATION_DELAY_MS;
        long meterPollWindowMs = (long) SecurityConstants.METER_POLL_MAX_ATTEMPTS * SecurityConstants.METER_POLL_DELAY_MS;

        assertTrue(flowVerifyWindowMs > 5000L, "Flow verification wait must exceed ONOS 5s flowPollFrequency");
        assertTrue(meterPollWindowMs > 10000L, "Meter poll wait must exceed ONOS 10s meterStatsPollInterval");
        assertTrue(SecurityConstants.METER_WAIT_SLA_TIMEOUT_MS > meterPollWindowMs,
                "Meter SLA watchdog must exceed meter poll timeout");
    }

    @Test
    void testWatchdogCustomTimeoutOverload() throws InterruptedException {
        CountDownLatch rolledBack = new CountDownLatch(1);
        AtomicReference<String> reasonRef = new AtomicReference<>();
        EnforcementService mockSvc = mock(EnforcementService.class);
        doAnswer(inv -> {
            reasonRef.set(inv.getArgument(1));
            rolledBack.countDown();
            return true;
        }).when(mockSvc).rollbackContext(any(), any());

        EnforcementWatchdog wd = new EnforcementWatchdog(mockSvc);
        try {
            EnforcementContext ctx = EnforcementContext.create(new HostSecurityRecord("AA:BB:CC:DD:EE:10", "10.10.10.210", System.currentTimeMillis()), null, "corr-1");
            wd.startTimer(ctx, 150L);
            assertTrue(rolledBack.await(2, TimeUnit.SECONDS), "Custom 150ms watchdog timer must trigger rollback");
            assertEquals("SLA_TIMEOUT_EXCEEDED_150MS", reasonRef.get());
        } finally {
            wd.shutdown();
        }
    }

    @Test
    void testMeterManagerAwaitsRemovalBeforeSubmittingReplacement() {
        MeterManagerImpl mgr = new MeterManagerImpl();
        CoreService core = mock(CoreService.class);
        ApplicationId appId = mock(ApplicationId.class);
        when(core.registerApplication(SecurityConstants.APP_ID)).thenReturn(appId);
        MeterService meterService = mock(MeterService.class);

        Meter m1 = mock(Meter.class);
        when(m1.meterCellId()).thenReturn(MeterId.meterId(1));
        when(m1.deviceId()).thenReturn(DeviceId.deviceId("of:0000000000000001"));
        when(m1.appId()).thenReturn(appId);
        when(m1.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(m1.bands()).thenReturn(Collections.emptyList());
        when(m1.state()).thenReturn(MeterState.ADDED);

        Meter m2 = mock(Meter.class);
        when(m2.meterCellId()).thenReturn(MeterId.meterId(2));
        when(m2.deviceId()).thenReturn(DeviceId.deviceId("of:0000000000000001"));
        when(m2.appId()).thenReturn(appId);
        when(m2.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(m2.bands()).thenReturn(Collections.emptyList());
        when(m2.state()).thenReturn(MeterState.ADDED);

        // First submit returns m1,m2; after withdraw, simulate 2 polls still showing m1 before disappearing
        AtomicInteger submitCalls = new AtomicInteger(0);
        AtomicInteger getMetersCalls = new AtomicInteger(0);
        when(meterService.submit(any(MeterRequest.class))).thenAnswer(inv -> submitCalls.incrementAndGet() % 2 == 1 ? m1 : m2);
        when(meterService.getAllMeters()).thenReturn(List.of(m1, m2));
        when(meterService.getMeters(any(DeviceId.class))).thenAnswer(inv -> {
            int c = getMetersCalls.incrementAndGet();
            return c <= 2 ? List.of(m1) : Collections.emptyList();
        });

        mgr.setCoreService(core);
        mgr.setMeterService(meterService);

        HostSecurityRecord host = new HostSecurityRecord("AA:BB:CC:DD:EE:20", "10.10.10.220", System.currentTimeMillis());
        List<String> first = mgr.createMeters(host, MeterProfile.LOW, 512, "tx-1");
        assertEquals(List.of("1", "2"), first);

        assertEquals(2, mgr.removeAllMeters("AA:BB:CC:DD:EE:20"));
        verify(meterService, times(2)).withdraw(any(MeterRequest.class), any(MeterCellId.class));

        // Replacement submit must poll getMeters() until m1 leaves the switch (>=3 calls)
        List<String> second = mgr.createMeters(host, MeterProfile.LOW, 512, "tx-2");
        assertEquals(List.of("1", "2"), second);
        assertTrue(getMetersCalls.get() >= 3, "Must wait for withdrawn meter to disappear before re-submitting");
    }
}


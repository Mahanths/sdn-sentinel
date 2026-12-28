package org.sdnsentinel.security.impl;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.impl.EnforcementWatchdog;
import org.sdnsentinel.security.impl.ExecutionPlanCompiler;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.EnforcementState;
import java.util.concurrent.Executors;
import java.lang.reflect.Field;
import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class PatchAStaleHostTest {
    private EnforcementServiceImpl service;
    private SecurityStoreService securityStoreService;
    private FlowManagerService flowManager;
    private EnforcementWatchdog watchdog;
    private ExecutionPlanCompiler compiler;
    private VerificationService verificationService;

    @Before
    public void setUp() throws Exception {
        service = new EnforcementServiceImpl();
        securityStoreService = mock(SecurityStoreService.class);
        flowManager = mock(FlowManagerService.class);
        watchdog = mock(EnforcementWatchdog.class);
        compiler = mock(ExecutionPlanCompiler.class);
        verificationService = mock(VerificationService.class);

        // Reflective field injection
        Field storeField = EnforcementServiceImpl.class.getDeclaredField("securityStoreService");
        storeField.setAccessible(true);
        storeField.set(service, securityStoreService);

        Field flowField = EnforcementServiceImpl.class.getDeclaredField("flowManager");
        flowField.setAccessible(true);
        flowField.set(service, flowManager);

        Field watchdogField = EnforcementServiceImpl.class.getDeclaredField("watchdog");
        watchdogField.setAccessible(true);
        watchdogField.set(service, watchdog);

        Field compilerField = EnforcementServiceImpl.class.getDeclaredField("compiler");
        compilerField.setAccessible(true);
        compilerField.set(service, compiler);

        Field verifyField = EnforcementServiceImpl.class.getDeclaredField("verificationService");
        verifyField.setAccessible(true);
        verifyField.set(service, verificationService);

        Field executorField = EnforcementServiceImpl.class.getDeclaredField("transactionExecutor");
        executorField.setAccessible(true);
        executorField.set(service, Executors.newSingleThreadExecutor());

        Field activeTxField = EnforcementServiceImpl.class.getDeclaredField("activeTransactions");
        activeTxField.setAccessible(true);
        activeTxField.set(service, new java.util.concurrent.ConcurrentHashMap<>());
    }

    @Test
    public void testUnknownMacBecomesCancelled() throws Exception {
        HostSecurityRecord host = new HostSecurityRecord("00:00:00:00:00:01", "10.0.0.1", System.currentTimeMillis());
        PolicyDecision decision = new PolicyDecision("00:00:00:00:00:01", "None", "P1", SecurityState.UNKNOWN, null, null, "Test", true, 0L);
        EnforcementContext ctx = EnforcementContext.create(host, decision, "EXEC1");
        
        when(securityStoreService.getHostByMac("00:00:00:00:00:01")).thenReturn(null);

        EnforcementResponse resp = service.executeContext(ctx);

        // Wait for async execution
        Thread.sleep(1000);

        EnforcementContext resultCtx = service.getContext(resp.getTransactionId());
        assertEquals(EnforcementState.CANCELLED, resultCtx.getState());

        verify(flowManager, never()).installBlockFlows(any(), any(), any());
        verify(flowManager, never()).removeAllFlows(anyString(), anyString());
        verify(watchdog, never()).startTimer(any());
    }
}

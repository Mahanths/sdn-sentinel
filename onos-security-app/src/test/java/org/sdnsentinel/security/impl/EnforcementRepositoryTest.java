package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit test verifying {@link EnforcementRepositoryImpl} thread-safe storage and recovery queries.
 */
public class EnforcementRepositoryTest {

    private EnforcementRepositoryImpl repository;

    @Before
    public void setUp() {
        repository = new EnforcementRepositoryImpl();
        repository.activate();
    }

    @After
    public void tearDown() {
        repository.deactivate();
    }

    @Test
    public void testSaveAndRetrieveLatestRecord() {
        EnforcementTransactionRecord initial = EnforcementTransactionRecord.initial(
                "EXEC-301", "COR-301", "00:AA:BB:11:22:33", "POL-QUARANTINE",
                ActionProfile.QUARANTINE, MeterProfile.MEDIUM
        );
        assertTrue(repository.save(initial));

        EnforcementTransactionRecord retrieved = repository.get("EXEC-301");
        assertNotNull(retrieved);
        assertEquals(EnforcementState.NEW, retrieved.getCurrentState());

        EnforcementTransactionRecord updated = initial.transitionTo(
                EnforcementState.INSTALLING, "Submitting to ONOS", 0, System.currentTimeMillis(), "PENDING", "NONE"
        );
        repository.save(updated);

        EnforcementTransactionRecord latest = repository.get("EXEC-301");
        assertEquals(EnforcementState.INSTALLING, latest.getCurrentState());
        assertEquals(2, repository.getHistory("EXEC-301").size());
    }

    @Test
    public void testGetInFlightTransactionsForBootTimeRecovery() {
        EnforcementTransactionRecord terminal = EnforcementTransactionRecord.initial(
                "EXEC-TERM-1", "COR-1", "11:11:11:11:11:11", "POL-1", ActionProfile.QUARANTINE, MeterProfile.MEDIUM
        ).transitionTo(EnforcementState.VERIFIED, "Success", 0, System.currentTimeMillis(), "PASS", "NONE");
        repository.save(terminal);

        EnforcementTransactionRecord inFlight1 = EnforcementTransactionRecord.initial(
                "EXEC-FLIGHT-2", "COR-2", "22:22:22:22:22:22", "POL-2", ActionProfile.HARD_BLOCK, MeterProfile.HIGH
        ).transitionTo(EnforcementState.INSTALLING, "Installing flows", 0, System.currentTimeMillis(), "PENDING", "NONE");
        repository.save(inFlight1);

        EnforcementTransactionRecord inFlight2 = EnforcementTransactionRecord.initial(
                "EXEC-FLIGHT-3", "COR-3", "33:33:33:33:33:33", "POL-3", ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM
        ).transitionTo(EnforcementState.ROLLING_BACK, "SLA Timeout Rollback", 1, System.currentTimeMillis(), "FAIL", "PENDING");
        repository.save(inFlight2);

        List<EnforcementTransactionRecord> inFlightList = repository.getInFlightTransactions();
        assertEquals("Repository must return exactly the 2 non-terminal transactions", 2, inFlightList.size());
    }

    @Test
    public void testCleanupOldTerminalRecords() throws InterruptedException {
        EnforcementTransactionRecord oldTerminal = EnforcementTransactionRecord.initial(
                "EXEC-OLD", "COR-OLD", "44:44:44:44:44:44", "POL-OLD", ActionProfile.ALLOW_NORMAL, MeterProfile.MEDIUM
        ).transitionTo(EnforcementState.VERIFIED, "Done", 0, System.currentTimeMillis() - 1000, "PASS", "NONE")
         .withTransitionTime(System.currentTimeMillis() - 1000);
        repository.save(oldTerminal);

        EnforcementTransactionRecord active = EnforcementTransactionRecord.initial(
                "EXEC-ACTIVE", "COR-ACT", "55:55:55:55:55:55", "POL-ACT", ActionProfile.QUARANTINE, MeterProfile.MEDIUM
        );
        repository.save(active);

        int removed = repository.cleanupOldRecords(100);
        assertEquals("Repository must purge expired terminal records", 1, removed);
        assertEquals("Active non-terminal record must be retained", 1, repository.getAll().size());
    }
}

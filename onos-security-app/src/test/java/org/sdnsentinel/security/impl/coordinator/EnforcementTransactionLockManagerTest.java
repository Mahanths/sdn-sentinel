package org.sdnsentinel.security.impl.coordinator;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementTransactionLockManager} mutual exclusion and cleanup behavior.
 */
public class EnforcementTransactionLockManagerTest {

    private EnforcementTransactionLockManagerImpl lockManager;

    @Before
    public void setUp() {
        lockManager = new EnforcementTransactionLockManagerImpl();
        lockManager.activate();
    }

    @After
    public void tearDown() {
        lockManager.deactivate();
    }

    @Test
    public void testTryLockAcquisitionAndRelease() {
        String mac = "00:11:22:33:44:55";
        String exec1 = "EXEC-LOCK-1";
        String exec2 = "EXEC-LOCK-2";

        assertTrue("First acquisition must succeed", lockManager.tryLock(mac, exec1));
        assertTrue(lockManager.isLocked(mac));
        assertEquals(exec1, lockManager.getOwner(mac));

        assertFalse("Second acquisition by different execution ID must fail", lockManager.tryLock(mac, exec2));
        assertEquals(exec1, lockManager.getOwner(mac));

        // Re-locking by same execution ID should succeed (reentrant / idempotent)
        assertTrue("Reentrant acquisition by owner must succeed", lockManager.tryLock(mac, exec1));

        lockManager.unlock(mac, exec1);
        assertFalse("MAC must be unlocked after release", lockManager.isLocked(mac));
        assertNull(lockManager.getOwner(mac));
    }

    @Test
    public void testBlockingLockSuccessAndTimeout() {
        String mac = "AA:BB:CC:DD:EE:FF";
        String exec1 = "EXEC-BLOCK-1";
        String exec2 = "EXEC-BLOCK-2";

        assertTrue(lockManager.lock(mac, exec1, 100L));
        assertFalse("Blocking lock must return false if timeout expires while locked", lockManager.lock(mac, exec2, 50L));
    }

    @Test
    public void testCleanupAbandonedLocks() throws InterruptedException {
        String mac = "11:22:33:44:55:66";
        String exec1 = "EXEC-ABANDONED-1";

        assertTrue(lockManager.tryLock(mac, exec1));
        assertTrue(lockManager.isLocked(mac));

        // Sleep briefly so lock timestamp is older than lease duration
        Thread.sleep(60L);

        int cleaned = lockManager.cleanupAbandonedLocks(40L);
        assertEquals("Must purge exactly one abandoned lock", 1, cleaned);
        assertFalse("MAC must be unlocked after abandoned lock cleanup", lockManager.isLocked(mac));
    }
}

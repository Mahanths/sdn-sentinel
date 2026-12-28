package org.sdnsentinel.security.impl.coordinator;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable configuration object isolating SLA-bound step timeouts (`Rule 6` & `Refinement 3`).
 * Centralizes queue, compile, install, verify, rollback, recovery, and lock lease duration limits.
 * Only consumed by the {@link EnforcementTransactionCoordinator} hub and peer spokes.
 */
public final class EnforcementTimeoutConfig implements Serializable {

    private static final long serialVersionUID = 1L;

    private final long queueTimeoutMs;
    private final long compileTimeoutMs;
    private final long installTimeoutMs;
    private final long verifyTimeoutMs;
    private final long rollbackTimeoutMs;
    private final long recoveryTimeoutMs;
    private final long lockLeaseTimeoutMs;

    public EnforcementTimeoutConfig(long queueTimeoutMs,
                                    long compileTimeoutMs,
                                    long installTimeoutMs,
                                    long verifyTimeoutMs,
                                    long rollbackTimeoutMs,
                                    long recoveryTimeoutMs,
                                    long lockLeaseTimeoutMs) {
        this.queueTimeoutMs = queueTimeoutMs > 0 ? queueTimeoutMs : 30_000L;
        this.compileTimeoutMs = compileTimeoutMs > 0 ? compileTimeoutMs : 5_000L;
        this.installTimeoutMs = installTimeoutMs > 0 ? installTimeoutMs : 30_000L;
        this.verifyTimeoutMs = verifyTimeoutMs > 0 ? verifyTimeoutMs : 20_000L;
        this.rollbackTimeoutMs = rollbackTimeoutMs > 0 ? rollbackTimeoutMs : 30_000L;
        this.recoveryTimeoutMs = recoveryTimeoutMs > 0 ? recoveryTimeoutMs : 15_000L;
        this.lockLeaseTimeoutMs = lockLeaseTimeoutMs > 0 ? lockLeaseTimeoutMs : 30_000L;
    }

    /**
     * Returns standard enterprise default timeout configuration (`Queue=30s`, `Compile=5s`, `Install=30s`, `Verify=20s`, `Rollback=30s`).
     */
    public static EnforcementTimeoutConfig defaults() {
        return new EnforcementTimeoutConfig(30_000L, 5_000L, 30_000L, 20_000L, 30_000L, 15_000L, 30_000L);
    }

    public long getQueueTimeoutMs() { return queueTimeoutMs; }
    public long getCompileTimeoutMs() { return compileTimeoutMs; }
    public long getInstallTimeoutMs() { return installTimeoutMs; }
    public long getVerifyTimeoutMs() { return verifyTimeoutMs; }
    public long getRollbackTimeoutMs() { return rollbackTimeoutMs; }
    public long getRecoveryTimeoutMs() { return recoveryTimeoutMs; }
    public long getLockLeaseTimeoutMs() { return lockLeaseTimeoutMs; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnforcementTimeoutConfig that = (EnforcementTimeoutConfig) o;
        return queueTimeoutMs == that.queueTimeoutMs &&
               compileTimeoutMs == that.compileTimeoutMs &&
               installTimeoutMs == that.installTimeoutMs &&
               verifyTimeoutMs == that.verifyTimeoutMs &&
               rollbackTimeoutMs == that.rollbackTimeoutMs &&
               recoveryTimeoutMs == that.recoveryTimeoutMs &&
               lockLeaseTimeoutMs == that.lockLeaseTimeoutMs;
    }

    @Override
    public int hashCode() {
        return Objects.hash(queueTimeoutMs, compileTimeoutMs, installTimeoutMs, verifyTimeoutMs, rollbackTimeoutMs, recoveryTimeoutMs, lockLeaseTimeoutMs);
    }

    @Override
    public String toString() {
        return String.format("EnforcementTimeoutConfig{queue=%dms, compile=%dms, install=%dms, verify=%dms, rollback=%dms, recovery=%dms, lease=%dms}",
                queueTimeoutMs, compileTimeoutMs, installTimeoutMs, verifyTimeoutMs, rollbackTimeoutMs, recoveryTimeoutMs, lockLeaseTimeoutMs);
    }
}

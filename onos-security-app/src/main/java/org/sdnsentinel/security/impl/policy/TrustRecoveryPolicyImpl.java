package org.sdnsentinel.security.impl.policy;

import org.osgi.service.component.annotations.Component;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.TrustRecoveryPolicy;

/**
 * Implementation of TrustRecoveryPolicy.
 * Recovers trust based on bounded intervals without recent attacks while respecting
 * OFFLINE and manual policy restrictions.
 */
@Component(immediate = true, service = TrustRecoveryPolicy.class)
public class TrustRecoveryPolicyImpl implements TrustRecoveryPolicy {

    private static final long RECOVERY_INTERVAL_MS = 60_000; // 1 minute
    private static final double RECOVERY_AMOUNT_PER_INTERVAL = 2.0;
    private static final double MAX_RECOVERY_PER_STEP = 10.0;

    @Override
    public double calculateRecovery(HostSecurityRecord record) {
        if (record == null) {
            return 0.0;
        }
        if (record.getCurrentState() == SecurityState.OFFLINE) {
            return 0.0;
        }
        if (record.hasDurableManualOverride()) {
            return 0.0;
        }
        if (record.getTrustScore() >= 100.0f) {
            return 0.0;
        }

        long now = System.currentTimeMillis();
        long lastAttack = record.getLastAttackDetected();
        if (lastAttack > 0 && (now - lastAttack) <= RECOVERY_INTERVAL_MS) {
            return 0.0;
        }

        long anchor = record.getLastTrustUpdate() > 0 ? record.getLastTrustUpdate() : record.getCreatedAt();
        if (anchor <= 0) {
            return 0.0;
        }

        long timeSinceLastUpdate = Math.max(0L, now - anchor);
        long intervalsPassed = timeSinceLastUpdate / RECOVERY_INTERVAL_MS;
        if (intervalsPassed <= 0) {
            return 0.0;
        }

        double rawRecovery = intervalsPassed * RECOVERY_AMOUNT_PER_INTERVAL;
        double boundedStep = Math.min(rawRecovery, MAX_RECOVERY_PER_STEP);
        double headroom = Math.max(0.0, 100.0 - record.getTrustScore());
        return Math.min(boundedStep, headroom);
    }
}

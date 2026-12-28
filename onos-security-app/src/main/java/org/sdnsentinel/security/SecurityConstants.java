package org.sdnsentinel.security;

/**
 * Centralized constant definitions for the SDN Sentinel Security Platform.
 * All magic numbers, flow priorities, meter rates, trust thresholds, and timeouts
 * are defined here to ensure consistency across all managers and services.
 */
public final class SecurityConstants {

    private SecurityConstants() {
        // Prevent instantiation
    }

    // --- Application Metadata ---
    public static final String APP_ID = "org.sdnsentinel.security";
    public static final String APP_NAME = "org.sdnsentinel.security";
    public static final String APP_TITLE = "SDN Sentinel Security Platform";
    public static final String REST_API_PATH = "api/v1/security";

    // --- Flow Priorities ---
    public static final int PRIORITY_EMERGENCY_BLOCK = 50000;
    public static final int PRIORITY_HARD_BLOCK = 40000;
    public static final int PRIORITY_SOFT_BLOCK = 40000;
    public static final int PRIORITY_ISOLATE = 40000;
    public static final int PRIORITY_ISOLATE_DHCP_ALLOW = 40004;
    public static final int PRIORITY_ISOLATE_DNS_ALLOW = 40003;
    public static final int PRIORITY_RATE_LIMIT = 22000;
    public static final int PRIORITY_MONITOR = 20000;
    public static final int PRIORITY_BASELINE_NORMAL = 10;

    // --- Meter Rates (kbps) ---
    public static final int RATE_LOW_KBPS = 512;
    public static final int RATE_MEDIUM_KBPS = 1000;
    public static final int RATE_HIGH_KBPS = 5000;
    public static final int RATE_MAX_KBPS = 1000000;

    // --- Trust Thresholds ---
    public static final float TRUST_TRUSTED = 80.0f;
    public static final float TRUST_RATE_LIMIT_5MBPS = 70.0f;
    public static final float TRUST_RATE_LIMIT_1MBPS = 60.0f;
    public static final float TRUST_RATE_LIMIT_512KBPS = 50.0f;
    public static final float TRUST_ISOLATE = 30.0f;
    public static final float TRUST_BLOCK = 0.0f;

    // --- Timeouts & Retries (aligned with ONOS OpenFlowRuleProvider 5s flow poll & OpenFlowMeterProvider 10s meter poll) ---
    public static final int VERIFICATION_RETRIES = 16;
    public static final long VERIFICATION_DELAY_MS = 500L;
    public static final int METER_POLL_MAX_ATTEMPTS = 150;
    public static final long METER_POLL_DELAY_MS = 100L;
    public static final int METER_WITHDRAW_CONFIRM_RETRIES = 25;
    public static final long METER_WITHDRAW_CONFIRM_DELAY_MS = 200L;
    public static final long METER_WAIT_SLA_TIMEOUT_MS = 22000L;
    public static final int SYNC_INTERVAL_SECONDS = 60;
    public static final int HYSTERESIS_COUNT = 2;

    // --- Command Priorities ---
    public static final int CMD_PRIORITY_EMERGENCY = 100;
    public static final int CMD_PRIORITY_ADMIN = 80;
    public static final int CMD_PRIORITY_ML = 40;
    public static final int CMD_PRIORITY_RECOVERY = 20;

    // --- Recovery Timeouts (seconds) ---
    public static final int RECOVERY_TIMEOUT_LAB = 300;
    public static final int RECOVERY_TIMEOUT_OFFICE = 900;
    public static final int RECOVERY_TIMEOUT_ENTERPRISE = 1800;

    // --- OpenFlow Pipeline Table ---
    public static final int ENFORCEMENT_TABLE_ID = 0;

    // --- Cookie Namespace ---
    public static final long SENTINEL_COOKIE_NAMESPACE = 0x4700000000000000L;

    /**
     * Unified fallback check for protected gateway and infrastructure identities when
     * ProtectedAssetsRegistry is unavailable (e.g. cold boot or unit tests).
     * DEC-P2-01: Temporarily retains both 50:D4:F7:72:BE:CD and 00:00:00:00:00:FE until
     * physical LAN identity at 10.10.10.254 is confirmed.
     */
    public static boolean isProtectedFallbackIdentity(String mac, String ip) {
        String cleanIp = ip != null ? ip.trim() : "";
        if ("10.10.10.1".equals(cleanIp)
                || "10.10.10.254".equals(cleanIp)) {
            return true;
        }
        String cleanMac = mac != null ? mac.trim() : "";
        return "6E:8C:20:2A:6F:11".equalsIgnoreCase(cleanMac)
                || "50:D4:F7:72:BE:CD".equalsIgnoreCase(cleanMac)
                || "00:00:00:00:00:FE".equalsIgnoreCase(cleanMac)
                || "00:00:00:00:00:02".equalsIgnoreCase(cleanMac)
                || "00:00:00:00:00:03".equalsIgnoreCase(cleanMac);
    }
}

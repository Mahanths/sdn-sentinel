package org.sdnsentinel.security.model;

/**
 * Enterprise operator roles for role-based access control (RBAC) across the SDN Sentinel security platform (`Sub-Slice 6.4A`).
 * Governs command execution permissions and action profile capabilities (`Rule 14` & `ERROR_CODE_REGISTRY.md`).
 */
public enum OperatorRole {

    /**
     * Standard security operator. Authorized for normal traffic allowances (`ALLOW_NORMAL`), standard host quarantine (`QUARANTINE`),
     * and read-only telemetry dashboard observations (`GET /dashboard/*`).
     */
    OPERATOR(10, "Standard Operator"),

    /**
     * Network engineer. Authorized for traffic rate-limiting (`RATE_LIMIT`), OpenFlow meter band attachments,
     * and network topology recovery actions.
     */
    NETWORK_ENGINEER(20, "Network Engineer"),

    /**
     * Security administrator. Fully authorized across all action profiles, including priority immediate hard blocks (`HARD_BLOCK`),
     * global ingress drops (`DDOS`), and demonstration scenario execution (`RunDemoScenarioCommand`).
     */
    SECURITY_ADMIN(30, "Security Administrator"),

    /**
     * Automated system account (`ML & Trust Engine`). Authorized for all automated zero-trust pipeline transactions.
     */
    SYSTEM(100, "System Automated Engine");

    private final int privilegeLevel;
    private final String description;

    OperatorRole(int privilegeLevel, String description) {
        this.privilegeLevel = privilegeLevel;
        this.description = description;
    }

    public int getPrivilegeLevel() {
        return privilegeLevel;
    }

    public String getDescription() {
        return description;
    }

    /**
     * Checks if this role possesses equal or greater privilege level compared to the required minimum role.
     *
     * @param minimumRole the required minimum role
     * @return true if authorized, false if insufficient (`ERR_AUTH_002`)
     */
    public boolean hasMinimumPrivilege(OperatorRole minimumRole) {
        if (minimumRole == null) {
            return true;
        }
        return this.privilegeLevel >= minimumRole.privilegeLevel;
    }

    /**
     * Checks if this role is authorized to execute the given action profile policy.
     *
     * @param profile the target enforcement action profile
     * @return true if authorized, false if role is insufficient (`ERR_AUTH_002`)
     */
    public boolean canExecute(ActionProfile profile) {
        if (this == SYSTEM || this == SECURITY_ADMIN) {
            return true;
        }
        if (profile == null) {
            return true;
        }
        switch (profile) {
            case ALLOW_NORMAL:
            case QUARANTINE:
            case OBSERVATION:
                return this == OPERATOR || this == NETWORK_ENGINEER;
            case RATE_LIMIT_LOW:
            case RATE_LIMIT_MEDIUM:
            case RATE_LIMIT_HIGH:
                return this == NETWORK_ENGINEER;
            case SOFT_BLOCK:
            case HARD_BLOCK:
            case EMERGENCY_BLOCK:
            case TOTAL_ISOLATION:
                return false; // Only SECURITY_ADMIN or SYSTEM can perform hard blocks/emergency/total isolation
            default:
                return false;
        }
    }
}

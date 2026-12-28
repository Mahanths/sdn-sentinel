"""
SDN Sentinel — Centralized Configuration Parameters (Phase 6 / v8.1)
Centralizes timeout windows, retry counts, polling intervals, and health thresholds.
"""

# Timeout Windows (seconds)
BOOT_TIMEOUT = 120
REST_TIMEOUT = 15
COMMAND_TIMEOUT = 15
CONTAINER_STARTUP_TIMEOUT = 30

# Retry Policy Defaults
MAX_RETRIES = 3
RETRY_DELAY = 1.0
RETRY_MAX_DELAY = 10.0

# Watchdog & Monitoring Intervals
WATCHDOG_INTERVAL = 5
WATCHDOG_FAILURE_THRESHOLD = 3
WATCHDOG_WINDOW_SEC = 15

# Health Scoring Thresholds
HEALTH_THRESHOLDS = {
    "excellent": 95.0,
    "healthy": 90.0,
    "warning": 80.0,
    "degraded": 60.0,
}

# SDN Managed Network Subnets (Policy-Driven Filtering)
SDN_MANAGED_SUBNETS = [
    "10.10.10.0/24",
    "10.20.20.0/24",
]

# Trust Engine Reward & Penalty Tuning Bounds (Policy-Driven Tuning)
TRUST_REWARD_MIN = 0.5
TRUST_REWARD_MAX = 2.0
TRUST_ATTACK_MIN = 8.0
TRUST_ATTACK_MAX = 20.0


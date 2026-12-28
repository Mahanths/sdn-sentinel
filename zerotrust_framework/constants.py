"""
Zero-Trust Framework Constants and Configuration
Defines all system-wide constants, thresholds, and settings
"""

# ============================================================================
# FEATURE ENGINEERING CONSTANTS
# ============================================================================

# 8 Core Features (Universal across datasets)
CORE_FEATURES = [
    'Duration',           # Flow duration in seconds
    'Bytes_Fwd',          # Forward direction bytes
    'Bytes_Bwd',          # Backward direction bytes
    'Packets_Fwd',        # Forward direction packets
    'Packets_Bwd',        # Backward direction packets
    'Flow_IAT_Mean',      # Inter-arrival time mean
    'Active_Mean',        # Active duration mean
    'Idle_Mean'           # Idle duration mean
]

# Extended Features (8-15 features for better classification)
EXTENDED_FEATURES = CORE_FEATURES + [
    'Fwd_IAT_Max',        # Forward inter-arrival time max
    'Bwd_IAT_Max',        # Backward inter-arrival time max
    'Active_Max',         # Active duration max
    'Idle_Max',           # Idle duration max
    'Fwd_PSH_Cnt',        # Forward push flag count
    'Bwd_PSH_Cnt'         # Backward push flag count
]

FEATURE_COUNT = len(EXTENDED_FEATURES)
NUM_FEATURES = 15  # For model input shape

# ============================================================================
# ML MODEL CONSTANTS
# ============================================================================

# Isolation Forest Configuration
IF_N_ESTIMATORS = 200
IF_CONTAMINATION = 0.1  # Expected % of anomalies
IF_RANDOM_STATE = 42

# Anomaly Score Threshold
IF_ANOMALY_THRESHOLD = 0.7  # Score above this triggers XGBoost

# XGBoost Configuration
XGB_MAX_DEPTH = 6
XGB_LEARNING_RATE = 0.1
XGB_N_ESTIMATORS = 100
XGB_SCALE_POS_WEIGHT = 9  # 9:1 ratio of benign:attack
XGB_RANDOM_STATE = 42

# XGBoost Malicious Probability Threshold
XGB_MALICIOUS_THRESHOLD = 0.5  # Classify as attack if prob > 0.5

# ============================================================================
# ATTACK CLASSIFICATION
# ============================================================================

ATTACK_TYPES = {
    0: 'Benign',
    1: 'PortScan',
    2: 'DDoS',
    3: 'MITM',
    4: 'LateralMovement',
    5: 'DataExfiltration',
    6: 'Reconnaissance',
    # G1: Spoofing Attacks
    7: 'IPSpoofing',
    8: 'MACSpoofing',
    9: 'ARPSpoofing',
    # Additional Brute Force Variants (for extended training)
    10: 'SSHBruteforce',
    11: 'FTPBruteforce',
    12: 'RDPBruteforce',
    # DoS/DDoS Variants
    13: 'SYNFlood',
    14: 'UDPFlood',
    15: 'ICMPFlood',
    16: 'HTTPFlood',
    17: 'Slowloris',
    # Web Attacks
    18: 'SQLInjection',
    19: 'XSSAttack',
    20: 'XXEInjection',
    # Malware/Botnet
    21: 'BotnetActivity',
    22: 'MalwareDistribution',
    # Reconnaissance
    23: 'DNSTunneling',
    24: 'NetworkMapping',
    # Lateral Movement
    25: 'PassTheHash',
    26: 'PrivilegeEscalation',
    27: 'RCEExploit',
    # Data Exfiltration Variants
    28: 'DNSExfiltration',
    29: 'HTTPTunneling',
    # Other
    30: 'CertificateSpoofing',
    31: 'ZeroDayExploit'
}

REVERSE_ATTACK_TYPES = {v: k for k, v in ATTACK_TYPES.items()}

# ============================================================================
# TRUST SCORE ENGINE
# ============================================================================

# Trust Score Tiers
TRUST_TIERS = {
    'HIGH': (80, 100),        # ≥80: Normal forwarding
    'MEDIUM': (60, 79),       # 60-79: Monitoring
    'LOW': (40, 59),          # 40-59: Bandwidth throttling
    'VERY_LOW': (0, 39)       # <40: Immediate isolation
}

# Trust Score Calculation Weights
TRUST_WEIGHTS = {
    'anomaly_score': 0.35,           # IF anomaly score
    'malicious_probability': 0.35,   # XGB malicious prob
    'historical_behavior': 0.15,     # Historical patterns
    'recovery_rate': 0.10,           # Recovery from anomalies
    'time_decay': 0.05               # Time-based penalties
}

# Time-based decay (trust decreases over time without verification)
TRUST_DECAY_RATE = 0.02  # Per 24 hours
TRUST_DECAY_INTERVAL = 86400  # 24 hours in seconds

# Recovery parameters
TRUST_RECOVERY_RATE = 0.05  # Per benign flow
RECOVERY_LOOKBACK_HOURS = 168  # 1 week

# ============================================================================
# POLICY ENFORCEMENT
# ============================================================================

# SDN Actions by Trust Tier
POLICY_RULES = {
    'HIGH': {
        'action': 'normal_forwarding',
        'priority': 100,
        'idle_timeout': 300,  # 5 minutes
        'hard_timeout': 0,    # No hard timeout
        'monitored': False
    },
    'MEDIUM': {
        'action': 'monitor_short_timeout',
        'priority': 90,
        'idle_timeout': 60,   # 1 minute
        'hard_timeout': 300,  # 5 minutes
        'monitored': True
    },
    'LOW': {
        'action': 'bandwidth_throttle',
        'priority': 80,
        'idle_timeout': 30,   # 30 seconds
        'hard_timeout': 120,  # 2 minutes
        'monitored': True,
        'meter_rate': '1Mbps'  # Bandwidth limit
    },
    'VERY_LOW': {
        'action': 'isolate',
        'priority': 70,
        'idle_timeout': 10,
        'hard_timeout': 30,
        'monitored': True,
        'drop': True
    }
}

# Meter rates for bandwidth throttling
METER_RATES = {
    'CRITICAL': '100kbps',
    'HIGH': '500kbps',
    'MEDIUM': '2Mbps',
    'LOW': '10Mbps'
}

# ============================================================================
# DEVICE DISCOVERY
# ============================================================================

# Device monitoring parameters
DEVICE_TIMEOUT = 300  # 5 minutes - mark device offline if no traffic
DEVICE_ACTIVITY_WINDOW = 3600  # 1 hour - analyze recent activity
DEVICE_HISTORY_WINDOW = 604800  # 7 days - keep historical data

# ============================================================================
# FLOW COLLECTION
# ============================================================================

# OpenFlow statistics collection
FLOW_STATS_INTERVAL = 10  # seconds
FLOW_BATCH_SIZE = 100    # Number of flows before processing
FLOW_BATCH_TIMEOUT = 5   # seconds - max wait before batch

# Flow timeout
IDLE_FLOW_TIMEOUT = 120  # 2 minutes
ACTIVE_FLOW_TIMEOUT = 300  # 5 minutes

# ============================================================================
# MONITORING & ALERTS
# ============================================================================

# Alert thresholds
ALERT_THRESHOLD_ANOMALY = 0.8       # Anomaly score
ALERT_THRESHOLD_MALICIOUS = 0.7     # Malicious probability
TRUST_ALERT_THRESHOLD = 50          # Trust score < 50

# Alert severity levels
ALERT_SEVERITY = {
    'CRITICAL': 1,      # Immediate isolation
    'HIGH': 2,          # Rapid response needed
    'MEDIUM': 3,        # Monitor closely
    'LOW': 4            # Log for later analysis
}

# ============================================================================
# RETRAINING CONSTANTS
# ============================================================================

# Controlled periodic retraining
RETRAINING_INTERVAL = 604800  # 7 days in seconds
RETRAINING_MIN_SAMPLES = 5000  # Minimum samples to retrain
RETRAINING_STRATEGY = 'weekly'  # 'daily', 'weekly', 'monthly'

# Verified anomaly collection
ANOMALY_CONFIDENCE_THRESHOLD = 0.95  # Only use high-confidence anomalies
MIN_VERIFIED_ANOMALIES = 100

# ============================================================================
# PERFORMANCE & SCALABILITY
# ============================================================================

# Latency targets (milliseconds)
LATENCY_TARGETS = {
    'feature_extraction': 5,    # Extract features
    'if_inference': 5,          # Isolation Forest prediction
    'xgb_inference': 20,        # XGBoost prediction
    'trust_scoring': 10,        # Calculate trust score
    'policy_generation': 20,    # Generate SDN rules
    'total_pipeline': 100       # Total decision latency
}

# Batch processing for scalability
BATCH_PROCESSING = {
    'enabled': True,
    'size': 1000,              # Process 1000 flows at once
    'workers': 4,              # Parallel workers
    'queue_depth': 10000       # Max queue size
}

# ============================================================================
# DATABASE & LOGGING
# ============================================================================

# Prediction logging
LOG_PREDICTIONS = True
LOG_LEVEL = 'INFO'  # DEBUG, INFO, WARNING, ERROR, CRITICAL

# Database storage
DB_TYPE = 'sqlite'  # sqlite, postgresql
DB_RETENTION_DAYS = 90  # Keep data for 90 days
ANOMALY_RETENTION_DAYS = 365  # Keep anomalies for 1 year

# ============================================================================
# DATASET CONFIGURATION
# ============================================================================

# CICIDS2017 Feature Mapping
CICIDS_FEATURE_MAPPING = {
    ' Duration': 'Duration',
    ' Total Fwd Packets': 'Packets_Fwd',
    ' Total Backward Packets': 'Packets_Bwd',
    ' Total Length of Fwd Packets': 'Bytes_Fwd',
    ' Total Length of Bwd Packets': 'Bytes_Bwd',
    ' Fwd Packet Length Mean': 'Fwd_Length_Mean',
    ' Bwd Packet Length Mean': 'Bwd_Length_Mean',
    ' Flow IAT Mean': 'Flow_IAT_Mean',
    ' Active Mean': 'Active_Mean',
    ' Idle Mean': 'Idle_Mean',
}

CICIDS_LABEL_MAPPING = {
    'Benign': 0,
    'DDoS': 1,
    'DoS Hulk': 1,
    'DoS GoldenEye': 1,
    'DoS Slowloris': 1,
    'DoS SlowHTTPTest': 1,
    'Heartbleed': 1,
    'Web Attack Brute Force': 1,
    'Web Attack XSS': 1,
    'Web Attack SQL Injection': 1,
    'Infiltration': 1,
    'PortScan': 1,
    'Bot': 1
}

# ============================================================================
# SDN CONTROLLER CONSTANTS
# ============================================================================

# ONOS Controller
ONOS_HOST = 'localhost'
ONOS_PORT = 8181
ONOS_USER = 'onos'
ONOS_PASSWORD = 'rocks'

# OpenFlow Constants
OPENFLOW_VERSION = '1.5'
OPENFLOW_CONTROLLER = 'tcp:192.168.1.1:6653'

# Switch constants
SWITCH_PORT_CONTROLLER = 'CONTROLLER'
PACKET_IN_BUFFER_SIZE = 65535

# ============================================================================
# SYSTEM CONSTANTS
# ============================================================================

# Framework name and version
FRAMEWORK_NAME = 'SDN Zero-Trust Security Framework'
FRAMEWORK_VERSION = '1.0.0'

# Operation mode
OPERATION_MODE = 'production'  # 'development', 'testing', 'production'

# Enable/Disable components
ENABLE_DEVICE_DISCOVERY = True
ENABLE_FLOW_COLLECTION = True
ENABLE_ML_INFERENCE = True
ENABLE_POLICY_ENFORCEMENT = True
ENABLE_MONITORING = True
ENABLE_RETRAINING = True

# System resource limits
MAX_DEVICES = 5000
MAX_FLOWS_PER_SEC = 100000
MAX_QUEUE_SIZE = 50000
MAX_MEMORY_MB = 4096

# Timeout for external API calls
API_TIMEOUT = 30  # seconds
API_RETRIES = 3

# ============================================================================
# FEATURE SCALING PARAMETERS
# ============================================================================

# Used for normalizing features before ML inference
FEATURE_SCALING_METHOD = 'standard'  # 'standard' or 'minmax'

# Standard scaling (mean=0, std=1)
FEATURE_MEANS = {}      # Will be loaded from training data
FEATURE_STDS = {}       # Will be loaded from training data

# Min-Max scaling (0-1 range)
FEATURE_MINS = {}       # Will be loaded from training data
FEATURE_MAXS = {}       # Will be loaded from training data

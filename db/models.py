import json
from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, JSON, Boolean, Text
from sqlalchemy.sql import func
from sqlalchemy.orm import synonym, relationship
from .database import Base

class Host(Base):
    __tablename__ = "endpoints"
    __table_args__ = {"extend_existing": True}

    mac = Column(String, primary_key=True)
    host_uuid = Column(String, unique=True, nullable=True)
    ip = Column(String, unique=True, nullable=False)
    hostname = Column(String, nullable=True)
    vendor = Column(String, nullable=True)
    os = Column(String, default="Unknown")
    manual_action = Column(String, nullable=True)
    packet_count = Column(Integer, default=0)
    byte_count = Column(Integer, default=0)
    flow_count = Column(Integer, default=0)
    last_seen = Column(Float, default=0.0)
    created_at = Column(Float, default=0.0)
    updated_at = Column(Float, default=0.0)
    alias = Column(String, nullable=True)
    owner = Column(String, nullable=True)
    tag = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    favorite = Column(Integer, default=0)
    pinned = Column(Integer, default=0)
    environment = Column(String, default='PRODUCTION')
    discovery_method = Column(String, default='FLOW')
    version = Column(Integer, default=1)
    lifecycle_state = Column(String, default='DISCOVERED')
    execution_id = Column(String, nullable=True)
    
    # Authorized ORM properties
    initializing_reason = Column(String, default="Initializing telemetry...")
    validated_flows = Column(Integer, default=0)
    telemetry_confidence = Column(Float, default=0.0)
    enforcement_state = Column(String, default='normal')
    trust_history = Column(Text, default='[]')
    trust_score = Column(Float, nullable=True, default=None)
    manual_override = Column(Boolean, default=False)
    enforcement_locked = Column(Boolean, default=False)
    override_type = Column(String, nullable=True)
    override_timestamp = Column(String, nullable=True)
    override_reason = Column(String, nullable=True)
    
    # Phase A+ Rich Asset Profiling
    department = Column(String, nullable=True)
    location = Column(String, nullable=True)
    purpose = Column(String, nullable=True)
    serial_number = Column(String, nullable=True)
    asset_id = Column(String, nullable=True)
    manual_icon = Column(String, nullable=True)
    
    # Synonyms for backward compatibility
    device_id = synonym('mac')

    trust_records = relationship("TrustScoreHistory", backref="endpoint", cascade="all, delete-orphan", order_by="desc(TrustScoreHistory.id)")

    @property
    def first_seen(self):
        return getattr(self, "created_at", None) or 0.0
    @first_seen.setter
    def first_seen(self, value):
        self.created_at = value



    @property
    def trust_state(self):
        t = self.trust_score
        if t is None: return "unknown"
        if t >= 80: return "high"
        elif t >= 50: return "medium"
        elif t >= 30: return "low"
        else: return "blocked"

    @property
    def status(self):
        t = self.trust_score
        if t is None: return "Initializing"
        if t >= 80: return "ALLOW"
        elif t >= 50: return "RATE_LIMIT"
        elif t >= 30: return "ISOLATE"
        else: return "BLOCK"
        
    @property
    def trust(self):
        return self.trust_score


    @property
    def associated_ips(self):
        return json.dumps([self.ip] if self.ip else [])
    @associated_ips.setter
    def associated_ips(self, value):
        try:
            lst = json.loads(value) if isinstance(value, str) else value
            self.ip = lst[0] if lst else None
        except:
            pass

class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    mac = Column(String, nullable=True)
    alert_type = Column(String, nullable=True)
    severity = Column(String, nullable=True)
    message = Column(String, nullable=True)
    timestamp = Column(Float, default=0.0)
    occurrences = Column(Integer, default=1)
    archived = Column(Boolean, default=False)
    archived_at = Column(DateTime, nullable=True)

    device_id = synonym('mac')
    attack_type = synonym('alert_type')
    anomaly_score = synonym('timestamp')
    action = synonym('message')

class Prediction(Base):
    __tablename__ = "flows"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    src_ip = Column(String, nullable=True)
    dst_ip = Column(String, nullable=True)
    src_mac = Column(String, nullable=True)
    dst_mac = Column(String, nullable=True)
    protocol = Column(String, nullable=True)
    anomaly_score = Column(Float, nullable=True)
    prediction_label = Column(String, nullable=True)
    confidence = Column(Float, nullable=True)
    timestamp = Column(Float, nullable=True)

    device_id = synonym('src_mac')
    prediction = synonym('prediction_label')

class Action(Base):
    __tablename__ = "policies"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    target_mac = Column(String, nullable=True)
    action = Column(String, nullable=True)
    priority = Column(Integer, nullable=True)
    active = Column(Integer, default=1)
    created_at = Column(Float, nullable=True)
    expires_at = Column(Float, nullable=True)

    device_id = synonym('target_mac')
    reason = synonym('action')

class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    mac = Column(String, nullable=True)
    alert_type = Column(String, nullable=True)
    severity = Column(String, nullable=True)
    message = Column(String, nullable=True)
    timestamp = Column(Float, default=0.0)

    def __init__(self, event_type=None, severity=None, device_id=None, src_ip=None, action=None, details=None, user=None):
        import uuid
        import time
        self.id = str(uuid.uuid4())
        self.mac = device_id
        self.alert_type = event_type
        self.severity = severity
        self.message = f"Action: {action} | Details: {details} | IP: {src_ip} | User: {user}"
        self.timestamp = time.time()

class FlowStatistic(Base):
    __tablename__ = "flow_statistics"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    device_id = Column(String, nullable=True)
    bytes = Column(Integer, default=0)
    packets = Column(Integer, default=0)
    duration = Column(Float, default=0.0)
    timestamp = Column(Float, default=0.0)

class PortStatistic(Base):
    __tablename__ = "port_statistics"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    device_id = Column(String, nullable=True)
    port_number = Column(Integer, nullable=True)
    rx_bytes = Column(Integer, default=0)
    tx_bytes = Column(Integer, default=0)
    timestamp = Column(Float, default=0.0)

class TrustScoreHistory(Base):
    __tablename__ = "trust_history"
    __table_args__ = {"extend_existing": True}

    id = Column(Integer, primary_key=True, autoincrement=True)
    mac = Column("mac", String, ForeignKey("endpoints.mac", ondelete="CASCADE"))
    trust_score = Column(Float, nullable=True, default=None)
    highest = Column(Float, nullable=True, default=None)
    lowest = Column(Float, nullable=True, default=None)
    average = Column(Float, nullable=True, default=None)
    version = Column(Integer, default=1)
    reason = Column(String, nullable=True)
    updated_at = Column(Float, default=0.0)

class PolicyRule(Base):
    __tablename__ = "policy_rules"
    __table_args__ = {"extend_existing": True}

    id = Column(String, primary_key=True)
    device_id = Column(String, nullable=True)
    rule_type = Column(String, nullable=True)
    action = Column(String, nullable=True)
    priority = Column(Integer, default=0)
    active = Column(Boolean, default=True)
    created_at = Column(Float, default=0.0)
    expires_at = Column(Float, default=0.0)

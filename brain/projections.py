from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional

class HostProjection(BaseModel):
    """
    Immutable DTO representing the single source of truth for a host.
    Composed from Repository, Trust Engine, and Metrics Registry.
    """
    mac: str
    vendor: Optional[str] = "Generic"
    trust_score: Optional[float] = None
    manual_action: Optional[str] = None
    associated_ips: List[str] = Field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    lifecycle_state: str = "discovered"
    enforcement_state: Optional[str] = None
    packet_count: int = 0
    byte_count: float = 0.0
    flow_count: int = 0
    trust_history: List[Dict[str, Any]] = Field(default_factory=list)
    behavior_profile: Dict[str, Any] = Field(default_factory=dict)
    version: int = 1
    execution_id: Optional[str] = ""

    class Config:
        extra = "allow"

    def __getitem__(self, item):
        return getattr(self, item)
        
    def __setitem__(self, key, value):
        setattr(self, key, value)
        
    def get(self, item, default=None):
        return getattr(self, item, default)

class ProjectionService:
    """
    Strictly composes information from authoritative owners.
    Does NOT calculate business logic, update trust, or mutate anything.
    """
    def __init__(self, repository_cls, trust_engine, metrics_registry):
        self.repository_cls = repository_cls
        self.trust_engine = trust_engine
        self.metrics_registry = metrics_registry

    @staticmethod
    def _parse_ips(raw_ips: Any) -> List[str]:
        import json
        if isinstance(raw_ips, list):
            return list(raw_ips)
        if not raw_ips:
            return []
        try:
            parsed = json.loads(raw_ips)
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    def _compose_projection(self, host_row: Dict[str, Any]) -> Optional[HostProjection]:
        from brain.api_server import normalize_host_schema

        raw_trust = host_row.get("trust_score")
        raw_enf = host_row.get("enforcement_state")
        raw_manual = host_row.get("manual_action") or host_row.get("manual_override")

        host_data = normalize_host_schema(dict(host_row))
        mac = host_data.get("mac")
        if not mac:
            return None

        metrics = self.metrics_registry.get_metrics(mac)
        trust_hist = self.trust_engine.get_trust_history(mac)
        behavior = self.trust_engine.get_behavior_profile(mac)
        ips = self._parse_ips(host_data.get("associated_ips"))

        # Preserve unknown trust strictly as None (never coerce to 0.0).
        trust_val = float(raw_trust) if raw_trust is not None else None
        host_data["trust_score"] = trust_val

        # Never fabricate a default "normal" enforcement state when unset or when trust is unknown.
        if raw_enf is None or (isinstance(raw_enf, str) and not raw_enf.strip()):
            enf_val = None
        elif trust_val is None and not raw_manual and str(raw_enf).lower() == "normal":
            enf_val = None
        else:
            enf_val = raw_enf

        kwargs = {k: v for k, v in host_data.items()}
        kwargs.update({
            "mac": mac,
            "vendor": host_data.get("vendor", "Generic"),
            "trust_score": trust_val,
            "manual_action": host_data.get("manual_action"),
            "associated_ips": ips,
            "first_seen": host_data.get("created_at") or 0.0,
            "last_seen": host_data.get("last_seen") or 0.0,
            "lifecycle_state": host_data.get("lifecycle_state", "discovered"),
            "enforcement_state": enf_val,
            "packet_count": metrics.get("packet_count", 0),
            "byte_count": float(metrics.get("byte_count", 0.0)),
            "flow_count": metrics.get("flow_count", 0),
            "trust_history": trust_hist,
            "behavior_profile": behavior,
            "version": host_data.get("version", 1),
            "execution_id": host_data.get("execution_id") or ""
        })
        return HostProjection(**kwargs)

    def build_projection(self, mac: str) -> Optional[HostProjection]:
        """Composes a projection for a single MAC."""
        from brain.api_server import get_db_context

        with get_db_context() as db:
            host_row = self.repository_cls.query(db, mac)
            if not host_row:
                return None

        return self._compose_projection(host_row)

    def build_all_projections(self) -> List[HostProjection]:
        """Composes projections for all active endpoints."""
        from brain.api_server import get_db_context

        projections = []
        with get_db_context() as db:
            rows = self.repository_cls.query_all(db)

        for host_row in rows:
            proj = self._compose_projection(host_row)
            if proj is not None:
                projections.append(proj)

        return projections

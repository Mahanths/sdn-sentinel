from brain.repository.base import execute_sql
from typing import Dict, Any, Optional, List
import re
import time
import logging
import uuid

logger = logging.getLogger(__name__)

_SAFE_COLUMN_RE = re.compile(r"^[a-z_][a-z0-9_]*$")

class VersionConflictError(Exception):
    pass

class HostRepository:
    """
    Authoritative Single Writer for Host state (Gate A).
    Implements optimistic concurrency using repository versions.
    """

    # Explicit safe allowlist for update_metadata(): security/trust/enforcement
    # columns are strictly excluded and may not be written via asset metadata updates.
    ALLOWED_METADATA_FIELDS = frozenset({
        "hostname",
        "vendor",
        "os",
        "device_type",
        "alias",
        "owner",
        "tag",
        "notes",
        "favorite",
        "pinned",
        "department",
        "location",
        "purpose",
        "serial_number",
        "asset_id",
        "manual_icon",
        "environment",
        "discovery_method",
        "entity_type",
        "port_confidence",
        "visibility",
        "is_uplink",
    })

    @staticmethod
    def _execute_update(db, host_uuid: str, expected_version: int, updates: Dict[str, Any], tx_id: Optional[str] = None, journal_entry: Optional[Dict[str, Any]] = None):
        """
        Executes an atomic update with optimistic concurrency control.
        Rejects if current_version != expected_version.
        """
        now = time.time()
        if not updates: return
        invalid_cols = [k for k in updates.keys() if not isinstance(k, str) or not _SAFE_COLUMN_RE.match(k)]
        if invalid_cols:
            raise ValueError(f"Invalid update column name(s): {invalid_cols}")
        updates["updated_at"] = now
        if tx_id: updates["execution_id"] = tx_id

        set_clauses = [f"{k} = :{k}" for k in updates.keys()]
        set_clauses.append("version = version + 1")

        params = {"host_uuid": host_uuid, "expected_version": expected_version}
        params.update(updates)

        update_sql = f"""
            UPDATE endpoints 
            SET {', '.join(set_clauses)} 
            WHERE host_uuid = :host_uuid AND version = :expected_version
        """
        res = execute_sql(db, update_sql, params)

        if res.rowcount == 0:
            # Check if host exists
            host = execute_sql(db, "SELECT version FROM endpoints WHERE host_uuid = :host_uuid", {"host_uuid": host_uuid}).fetchone()
            if host:
                raise VersionConflictError(f"Version conflict for {host_uuid}: expected {expected_version}, got {host[0]}")
            else:
                raise ValueError(f"Host {host_uuid} not found")

        if journal_entry and tx_id:
            action = journal_entry.get("action", "unknown")
            status = journal_entry.get("status", "pending")
            execute_sql(db, """
                INSERT INTO enforcement_history (mac, action, status, timestamp, tx_id, details)
                VALUES ((SELECT mac FROM endpoints WHERE host_uuid = :host_uuid), :action, :status, :timestamp, :tx_id, :details)
            """, {
                "host_uuid": host_uuid, "action": action, "status": status,
                "timestamp": now, "tx_id": tx_id, "details": journal_entry.get("details", "")
            })

        db.commit()

    @classmethod
    def discover_ip(cls, db, mac: str, ip: str, environment: str = "PRODUCTION", discovery_method: str = "FLOW") -> str:
        """
        Discovers a new host by MAC and IP, generating a unique host_uuid.
        """
        host_uuid = str(uuid.uuid4())
        now = time.time()
        ins_sql = """
            INSERT INTO endpoints (mac, host_uuid, ip, environment, discovery_method, created_at, updated_at, version, lifecycle_state) 
            VALUES (:mac, :host_uuid, :ip, :environment, :discovery_method, :now, :now, 1, 'DISCOVERED')
        """
        execute_sql(db, ins_sql, {
            "mac": mac, "host_uuid": host_uuid, "ip": ip, "environment": environment, 
            "discovery_method": discovery_method, "now": now
        })
        db.commit()
        return host_uuid

    @classmethod
    def resolve_mac(cls, db, host_uuid: str, expected_version: int, mac: str):
        """
        Resolves the MAC address for a discovered host.
        """
        from brain.api_server import normalize_mac
        normalized_mac = normalize_mac(mac) or mac
        cls._execute_update(db, host_uuid, expected_version, {"mac": normalized_mac, "lifecycle_state": "QUALIFIED"})

    @classmethod
    def update_metadata(cls, db, host_uuid: str, expected_version: int, metadata: Dict[str, Any]):
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be a dictionary")
        disallowed = sorted(k for k in metadata.keys() if k not in cls.ALLOWED_METADATA_FIELDS)
        if disallowed:
            raise ValueError(
                f"Non-authoritative or disallowed fields rejected by HostRepository.update_metadata(): {disallowed}"
            )
        if not metadata:
            return
        cls._execute_update(db, host_uuid, expected_version, dict(metadata))

    @classmethod
    def update_lifecycle(cls, db, host_uuid: str, expected_version: int, new_state: str):
        cls._execute_update(db, host_uuid, expected_version, {"lifecycle_state": new_state})

    @classmethod
    def apply_policy(cls, db, host_uuid: str, expected_version: int, action: str, tx_id: str, journal_entry: Dict[str, Any]):
        cls._execute_update(db, host_uuid, expected_version, {"manual_action": action}, tx_id=tx_id, journal_entry=journal_entry)

    @classmethod
    def query(cls, db, host_uuid: str) -> Optional[Dict[str, Any]]:
        from brain.api_server import normalize_mac
        normalized_uuid = normalize_mac(host_uuid) or host_uuid
        row = execute_sql(db, "SELECT * FROM endpoints WHERE host_uuid = :val OR mac = :val", {"val": normalized_uuid}).fetchone()
        return dict(row._mapping) if row else None

    @classmethod
    def query_by_mac(cls, db, mac: str) -> Optional[Dict[str, Any]]:
        # For legacy backward compatibility
        from brain.api_server import normalize_mac
        normalized_mac = normalize_mac(mac) or mac
        row = execute_sql(db, "SELECT * FROM endpoints WHERE mac = :mac", {"mac": normalized_mac}).fetchone()
        return dict(row._mapping) if row else None

    @classmethod
    def query_all(cls, db) -> List[Dict[str, Any]]:
        rows = execute_sql(db, "SELECT * FROM endpoints", {}).fetchall()
        return [dict(row._mapping) for row in rows]

    @classmethod
    def set_host_uuid(cls, db, mac: str, host_uuid: str):
        execute_sql(db, "UPDATE endpoints SET host_uuid = :uuid WHERE mac = :mac", {"uuid": host_uuid, "mac": mac})
        db.commit()

    @classmethod
    def delete_host_by_mac(cls, db, mac: str):
        execute_sql(db, "DELETE FROM endpoints WHERE mac = :mac", {"mac": mac})


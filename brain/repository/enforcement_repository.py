from brain.repository.base import execute_sql
from sqlalchemy.orm import Session
from sqlalchemy import text
import logging

logger = logging.getLogger("EnforcementRepository")

class EnforcementRepository:
    """
    Domain repository for enforcement history.
    """
    
    @staticmethod
    def get_history_by_mac(db: Session, mac: str) -> list:
        return execute_sql(db, "SELECT * FROM enforcement_history WHERE mac=? ORDER BY timestamp DESC", (mac,)).fetchall()

    @staticmethod
    def get_global_history(db: Session, limit: int = 50) -> list:
        return execute_sql(db, "SELECT * FROM enforcement_history ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()

    @staticmethod
    def reassign_legacy_device_id(db: Session, source_id: str, target_id: str) -> None:
        # Note: Preserving legacy table name (actions) and column (device_id) for behavioral equivalence
        execute_sql(db, "UPDATE actions SET device_id = :target WHERE device_id = :source", {"target": target_id, "source": source_id})

    @staticmethod
    def add_history(db: Session, mac: str, action: str, status: str, tx_id: str, timestamp: float, details: str) -> None:
        execute_sql(db, 
            "INSERT INTO enforcement_history (mac, action, status, tx_id, timestamp, details) VALUES (:mac, :action, :status, :tx_id, :timestamp, :details)",
            {"mac": mac, "action": action, "status": status, "tx_id": tx_id, "timestamp": timestamp, "details": details}
        )


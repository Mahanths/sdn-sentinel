from brain.repository.base import execute_sql
from sqlalchemy.orm import Session
from sqlalchemy import text
import logging

logger = logging.getLogger("TrustRepository")

class TrustRepository:
    """
    Domain repository for trust scores.
    """
    
    @staticmethod
    def delete_by_mac(db: Session, mac: str) -> None:
        execute_sql(db, "DELETE FROM trust_history WHERE mac=:mac", {"mac": mac})

    @staticmethod
    def reassign_legacy_device_id(db: Session, source_id: str, target_id: str) -> None:
        # Note: Preserving legacy table name (trust_score_history) and column (device_id) for behavioral equivalence
        res = db.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='trust_score_history'")).fetchone()
        if res:
            execute_sql(db, "UPDATE trust_score_history SET device_id = :target WHERE device_id = :source", {"target": target_id, "source": source_id})

    @staticmethod
    def insert_history(db: Session, mac: str, score: float, version: int, reason: str, updated_at: float) -> None:
        execute_sql(db, 
            "INSERT INTO trust_history (mac, trust_score, highest, lowest, average, version, reason, updated_at) VALUES (:mac, :score, :highest, :lowest, :average, :version, :reason, :updated_at)",
            {"mac": mac, "score": score, "highest": score, "lowest": score, "average": score, "version": version, "reason": reason, "updated_at": updated_at}
        )

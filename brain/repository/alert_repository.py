from brain.repository.base import execute_sql
from sqlalchemy.orm import Session
from sqlalchemy import text
from datetime import datetime, timezone
import logging

logger = logging.getLogger("AlertRepository")

class AlertRepository:
    """
    Domain repository for alerts.
    """
    
    @staticmethod
    def get_alerts(db: Session, active: bool = None, resolved: bool = None, archived: bool = False) -> list:
        query = "SELECT * FROM alerts"
        conditions = []
        params = {}
        
        if active:
            conditions.append("status = 'RUNNING'")
        if resolved is False:
            conditions.append("resolved = 0")
        elif resolved is True:
            conditions.append("resolved = 1")
            
        if archived is True:
            conditions.append("archived = 1")
        elif archived is False:
            conditions.append("(archived = 0 OR archived IS NULL)")
            
        # Ignore ancient seeded test data with timestamps before year 2024 (epoch ~1700000000)
        conditions.append("timestamp > 1700000000")
            
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY timestamp DESC, id DESC LIMIT 100"
        
        # We use legacy raw sqlite3 row factory format
        return execute_sql(db, query, params).fetchall()

    @staticmethod
    def get_critical_unresolved_count(db: Session) -> int:
        row = execute_sql(db, "SELECT count(*) as c FROM alerts WHERE severity='CRITICAL' AND resolved=0").fetchone()
        return row["c"] if row else 0

    @staticmethod
    def get_sync_violation_count(db: Session) -> int:
        row = execute_sql(db, "SELECT count(*) as c FROM alerts WHERE alert_type='SYNC_VIOLATION' AND resolved=0").fetchone()
        return row["c"] if row else 0

    @staticmethod
    def get_total_count(db: Session) -> int:
        row = execute_sql(db, "SELECT COUNT(*) FROM alerts").fetchone()
        return row[0] if row else 0

    @staticmethod
    def archive_alert(db: Session, alert_id: str) -> None:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        execute_sql(db, 
            "UPDATE alerts SET archived = 1, archived_at = :now WHERE id = :id", 
            {"now": now_str, "id": alert_id}
        )

    @staticmethod
    def archive_all_resolved(db: Session) -> None:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        execute_sql(db, 
            "UPDATE alerts SET archived = 1, archived_at = :now WHERE resolved = 1 AND (archived = 0 OR archived IS NULL)", 
            {"now": now_str}
        )

    @staticmethod
    def delete_by_mac(db: Session, mac: str) -> None:
        execute_sql(db, "DELETE FROM alerts WHERE mac=:mac", {"mac": mac})

    @staticmethod
    def reassign_mac(db: Session, source_mac: str, target_mac: str) -> None:
        execute_sql(db, "UPDATE alerts SET mac = :target WHERE mac = :source", {"target": target_mac, "source": source_mac})

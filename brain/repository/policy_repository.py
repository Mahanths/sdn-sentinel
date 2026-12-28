from brain.repository.base import execute_sql
from sqlalchemy.orm import Session
from sqlalchemy import text
import logging

logger = logging.getLogger("PolicyRepository")

class PolicyRepository:
    """
    Domain repository for policies.
    """
    
    @staticmethod
    def reassign_legacy_device_id(db: Session, source_id: str, target_id: str) -> None:
        # Note: Preserving legacy table name (policy_rules) and column (device_id) for behavioral equivalence
        execute_sql(db, "UPDATE policy_rules SET device_id = :target WHERE device_id = :source", {"target": target_id, "source": source_id})

#!/usr/bin/env python3
"""
SDN Sentinel — Database Migration Script (Phase 9)
Adds new tables (FlowStatistic, PortStatistic, TrustScoreHistory,
PolicyRule, AuditLog) without dropping existing data.

Usage:
    python db/migrate_add_tables.py
"""

import os
import sys
import logging

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from db.database import engine, Base
from db.models import (
    Host, Alert, Prediction, Action, AuditLog
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def migrate():
    """
    Create any tables that don't already exist.
    SQLAlchemy's create_all() is idempotent — it will NOT drop or alter
    existing tables, only create missing ones.
    """
    from sqlalchemy import inspect
    inspector = inspect(engine)
    existing_tables = inspector.get_table_names()

    logger.info(f"📋 Existing tables: {existing_tables}")

    # Create all tables defined in models.py
    Base.metadata.create_all(bind=engine)

    # Report what was created
    new_inspector = inspect(engine)
    new_tables = new_inspector.get_table_names()
    added = set(new_tables) - set(existing_tables)

    if added:
        logger.info(f"✅ Created new tables: {added}")
    else:
        logger.info("ℹ️  All tables already exist — no migration needed.")

    logger.info(f"📊 Total tables: {len(new_tables)}")
    for t in sorted(new_tables):
        cols = [c["name"] for c in new_inspector.get_columns(t)]
        logger.info(f"  • {t}: {len(cols)} columns")


if __name__ == "__main__":
    logger.info("🔄 Running database migration...")
    migrate()
    logger.info("✅ Migration complete.")

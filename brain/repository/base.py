import sqlite3
import logging

logger = logging.getLogger(__name__)

def execute_sql(db, sql: str, params=None):
    """
    Executes raw SQL across both SQLAlchemy Sessions and raw SQLite3 Connections.
    This bridge handles the dual-database context in api_server.py (get_db_context vs get_db_conn).
    """
    if params is None:
        params = {}
    
    if hasattr(db, "commit") and not isinstance(db, sqlite3.Connection):
        from sqlalchemy import text
        return db.execute(text(sql), params)
    else:
        return db.execute(sql, params)

import sqlite3
import os
import uuid
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sdnsentinel.db")

def migrate():
    if not os.path.exists(DB_PATH):
        logger.info(f"Database {DB_PATH} does not exist. Nothing to migrate. SQLAlchemy will create the new schema on first run.")
        return

    logger.info(f"Connecting to {DB_PATH} for Milestone 1 migration...")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Check if we already migrated
    cursor.execute("PRAGMA table_info(endpoints)")
    columns = [row[1] for row in cursor.fetchall()]
    
    if 'host_uuid' in columns:
        logger.info("Database already migrated (host_uuid exists).")
        conn.close()
        return

    logger.info("Migrating schema...")
    
    try:
        # Step 1: Create the new table
        cursor.execute("""
            CREATE TABLE endpoints_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_uuid VARCHAR UNIQUE,
                mac VARCHAR UNIQUE,
                environment VARCHAR DEFAULT 'PRODUCTION',
                discovery_method VARCHAR DEFAULT 'LEGACY',
                ip VARCHAR,
                hostname VARCHAR,
                vendor VARCHAR,
                trust_score FLOAT DEFAULT 70.0,
                lifecycle_state VARCHAR DEFAULT 'initializing',
                enforcement_state VARCHAR DEFAULT 'normal',
                version INTEGER DEFAULT 1,
                execution_id VARCHAR,
                os VARCHAR DEFAULT 'Unknown',
                manual_action VARCHAR,
                entity_type VARCHAR DEFAULT 'host',
                enrollment_source VARCHAR,
                packet_count INTEGER DEFAULT 0,
                byte_count INTEGER DEFAULT 0,
                flow_count INTEGER DEFAULT 0,
                last_seen FLOAT DEFAULT 0.0,
                created_at FLOAT DEFAULT 0.0,
                updated_at FLOAT DEFAULT 0.0,
                alias VARCHAR,
                owner VARCHAR,
                tag VARCHAR,
                notes TEXT,
                favorite BOOLEAN DEFAULT 0,
                pinned BOOLEAN DEFAULT 0,
                department VARCHAR,
                location VARCHAR,
                purpose VARCHAR,
                serial_number VARCHAR,
                asset_id VARCHAR,
                manual_icon VARCHAR,
                is_sdn BOOLEAN DEFAULT 0,
                sdn_mode VARCHAR,
                manual_override BOOLEAN DEFAULT 0,
                enforcement_locked BOOLEAN DEFAULT 0,
                override_type VARCHAR,
                override_timestamp VARCHAR,
                override_reason VARCHAR,
                device_type VARCHAR DEFAULT 'Unknown',
                port_confidence VARCHAR DEFAULT 'HIGH',
                visibility VARCHAR DEFAULT 'DIRECT',
                is_uplink BOOLEAN DEFAULT 0,
                telemetry_confidence FLOAT DEFAULT 0.0,
                trust_history VARCHAR DEFAULT '[]',
                behavior_profile VARCHAR DEFAULT '{}',
                device_reputation FLOAT DEFAULT 0.0,
                validated_flows INTEGER DEFAULT 0,
                last_attack VARCHAR,
                initializing_reason VARCHAR DEFAULT 'Initializing telemetry...'
            )
        """)

        # Step 2: Copy existing data, generating UUIDs and setting defaults
        cursor.execute("SELECT * FROM endpoints")
        rows = cursor.fetchall()

        cursor.execute("PRAGMA table_info(endpoints)")
        old_cols = [row[1] for row in cursor.fetchall()]

        logger.info(f"Migrating {len(rows)} existing rows...")

        for row in rows:
            row_dict = dict(zip(old_cols, row))
            new_uuid = str(uuid.uuid4())
            
            # Prepare values for insert, mapping old to new
            insert_cols = ['host_uuid', 'environment', 'discovery_method']
            insert_vals = [new_uuid, 'PRODUCTION', 'LEGACY']

            for col in old_cols:
                insert_cols.append(col)
                insert_vals.append(row_dict[col])

            placeholders = ','.join(['?'] * len(insert_cols))
            cursor.execute(f"INSERT INTO endpoints_new ({','.join(insert_cols)}) VALUES ({placeholders})", insert_vals)

        # Step 3: Swap tables
        logger.info("Dropping old table and renaming new table...")
        cursor.execute("DROP TABLE endpoints")
        cursor.execute("ALTER TABLE endpoints_new RENAME TO endpoints")
        
        # Step 4: Add index
        cursor.execute("CREATE INDEX idx_endpoints_host_uuid ON endpoints (host_uuid)")

        conn.commit()
        logger.info("Migration completed successfully.")

    except Exception as e:
        conn.rollback()
        logger.error(f"Migration failed: {e}")
        raise
    finally:
        conn.close()

if __name__ == "__main__":
    migrate()

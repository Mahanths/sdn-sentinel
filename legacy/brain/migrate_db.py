import sqlite3
import os

DB_PATH = "sdnsentinel.db"

def migrate():
    if not os.path.exists(DB_PATH):
        print(f"Database {DB_PATH} not found. Skipping migration (will be created by SQLAlchemy).")
        return

    print(f"Checking schema for {DB_PATH}...")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Get existing columns in 'hosts' table
    cursor.execute("PRAGMA table_info(hosts)")
    columns = [row[1] for row in cursor.fetchall()]
    
    new_columns = [
        ("flow_count", "INTEGER DEFAULT 0"),
        ("packet_count", "INTEGER DEFAULT 0"),
        ("byte_count", "FLOAT DEFAULT 0.0"),
        ("validated_flows", "INTEGER DEFAULT 0"),
        ("port_confidence", "VARCHAR DEFAULT 'HIGH'"),
        ("visibility", "VARCHAR DEFAULT 'DIRECT'"),
        ("is_uplink", "BOOLEAN DEFAULT 0")
    ]
    
    any_added = False
    for col_name, col_type in new_columns:
        if col_name not in columns:
            print(f"Adding column '{col_name}' to 'hosts' table...")
            try:
                cursor.execute(f"ALTER TABLE hosts ADD COLUMN {col_name} {col_type}")
                any_added = True
            except Exception as e:
                print(f"Error adding {col_name}: {e}")
        else:
            print(f"Column '{col_name}' already exists.")
            
    if any_added:
        conn.commit()
        print("Migration completed successfully.")
    else:
        print("No schema changes needed.")
        
    conn.close()

if __name__ == "__main__":
    migrate()

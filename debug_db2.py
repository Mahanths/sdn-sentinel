import os
os.environ["SDN_DB_PATH"] = "/tmp/test_sdn.db"
os.environ["DATABASE_URL"] = "sqlite:////tmp/test_sdn.db"
if os.path.exists("/tmp/test_sdn.db"): os.remove("/tmp/test_sdn.db")
from db.database import engine, Base
from db.models import Host
from brain.database import init_db

print("TEST ENGINE URL:", engine.url)
Base.metadata.create_all(engine)
init_db()

import sqlite3
c = sqlite3.connect("/tmp/test_sdn.db")
print("SCHEMA:")
print(c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='endpoints'").fetchone()[0])

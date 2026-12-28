import sqlite3
import time
from brain.database import engine
from brain.repository.host_repository import HostRepository
from sqlalchemy.orm import Session

with Session(engine) as db:
    HostRepository.discover_ip(db, mac="00:00:00:00:00:99", ip="10.0.0.99")
    db.commit()

conn = sqlite3.connect('sdnsentinel.db')
c = conn.cursor()
c.execute("SELECT ip, entity_type FROM endpoints WHERE ip='10.0.0.99'")
print(c.fetchone())
conn.close()

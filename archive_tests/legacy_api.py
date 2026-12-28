import sqlite3
import json

# read endpoints
conn = sqlite3.connect('sdnsentinel.db')
rows = conn.execute("SELECT * FROM endpoints").fetchall()
cols = [description[0] for description in conn.execute("SELECT * FROM endpoints").description]
for r in rows:
    print(dict(zip(cols, r)))

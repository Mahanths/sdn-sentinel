import requests
import sqlite3
import time
import os

db_name = "sdnsentinel.db"
# 1. Update DB to set trust_score = NULL for a host
conn = sqlite3.connect(db_name)
c = conn.cursor()
c.execute("INSERT OR IGNORE INTO endpoints (mac, ip, status) VALUES ('10:10:10:10:10:10', '10.10.10.111', 'Trusted')")
c.execute("UPDATE endpoints SET trust_score = NULL WHERE mac = '10:10:10:10:10:10'")
conn.commit()
conn.close()

# 2. Check via /hosts/{id}
print("Checking /hosts/10:10:10:10:10:10 ...")
try:
    resp = requests.get("http://localhost:5000/hosts/10:10:10:10:10:10")
    print("Response:", resp.status_code, resp.json())
except Exception as e:
    print(e)
